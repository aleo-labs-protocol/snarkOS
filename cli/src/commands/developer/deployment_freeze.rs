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

use super::{
    DEFAULT_ENDPOINT,
    Developer,
    Execute,
    ExecuteOptions,
    transfer_public::{DEFAULT_TRANSACTION_EXPIRES_IN, MIN_TRANSACTION_EXPIRES_IN, ProoflessOptions},
};

use snarkvm::{
    ledger::{block::BuiltinAction, committee::Committee},
    prelude::{Address, ConsensusVersion, Field, Literal, Network, Plaintext, Signature, Value},
    synthesizer::process::aleo_protocol_controls::{
        ACTION_FREEZE,
        ACTION_THAW,
        DEPLOYMENT_FREEZE_CONSENSUS_VERSION,
        DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
        FREEZE_DELAY,
        FREEZE_MAPPING,
        FreezeVote,
        FreezeWindow,
        MAX_PROTOCOL_VOTE_ENTRIES,
        NONCE_MAPPING,
        PROTOCOL_CONTROLS_PROGRAM_ID,
        ProtocolVote,
        ProtocolVoteMessage,
        SUBMIT_VOTES_FUNCTION,
        committee_list,
        is_deployment_freeze_enforced,
        signed_slots,
        submit_votes_inputs,
    },
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use indexmap::IndexMap;
use std::str::FromStr;
use ureq::http::Uri;

/// The default freeze duration, in blocks (about one day), counted from the block that passes the vote.
pub const DEFAULT_FREEZE_DURATION: u32 = 28_800;
/// The default number of blocks a signed vote stays valid for (about one day).
pub const DEFAULT_EXPIRES_IN: u32 = 28_800;
/// The smallest `--expires-in`, in blocks (a few minutes): the signatures have to be collected and
/// submitted before the payload expires.
pub const MIN_EXPIRES_IN: u32 = 100;
/// The name a submission in a `protocol_vote` built-in transaction is reported under.
const PROTOCOL_VOTE_OPERATION: &str = "aleo_protocol_controls.aleo/protocol_vote";
/// The help of `--transaction-expires-in`, the expiry of a submission in a built-in transaction.
pub(super) const TRANSACTION_EXPIRES_IN_HELP: &str = "The number of blocks, from the latest block, after which the submission can no longer be included. The submission never outlives the payload";

/// Prepares, tallies and submits signed votes on the deployment freeze (`aleo_protocol_controls.aleo`),
/// or shows it.
///
/// Validators do not send transactions. Each signs the payload printed by `payload` with
/// `snarkos account sign`; anyone collects the signatures, checks them with `tally`, and submits them
/// in one transaction with `submit`, paying its fee. The transaction is an execution of `submit_votes`
/// while the next block is before consensus version V25. From V25 it is a `protocol_vote` built-in
/// transaction, which carries no proof.
#[derive(Debug, Parser)]
pub struct DeploymentFreeze {
    #[clap(subcommand)]
    command: DeploymentFreezeCommand,
}

/// The action of a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Action {
    /// Freeze deployments until `--duration` blocks after the block that passes the vote.
    Freeze,
    /// End the current freeze.
    Thaw,
}

/// The node to query.
#[derive(Debug, Args)]
pub(super) struct EndpointArgs {
    /// The base URL of the node to query.
    #[clap(short, long, alias = "query", default_value = DEFAULT_ENDPOINT)]
    pub(super) endpoint: String,
}

/// The collected votes.
#[derive(Debug, Args)]
pub(super) struct VoteArgs {
    /// A file with one `<address> <signature>` per line, as validators returned them.
    #[clap(long)]
    pub(super) signatures: String,
    /// The payload the validators signed, as `payload` printed it.
    #[clap(long)]
    pub(super) payload: String,
}

#[derive(Debug, Subcommand)]
enum DeploymentFreezeCommand {
    /// Print the freeze, the vote nonce, and the committee's quorum threshold.
    Status {
        #[clap(flatten)]
        endpoint: EndpointArgs,
    },
    /// Print the payload validators sign for a vote on the current nonce, and the command to sign it.
    Payload {
        /// The action to vote on.
        #[clap(long, value_enum)]
        action: Action,
        /// The number of blocks from the block that passes the vote to the end of the freeze. A new freeze
        /// takes effect 60 blocks after that block, so it is in force for `duration - 60` blocks; a vote
        /// that renews a freeze already in force keeps its start. More than 60. Ignored for a thaw.
        #[clap(long, default_value_t = DEFAULT_FREEZE_DURATION)]
        duration: u32,
        /// The number of blocks, from the latest block, for which the signatures stay valid. At least 100.
        #[clap(long, default_value_t = DEFAULT_EXPIRES_IN)]
        expires_in: u32,
        #[clap(flatten)]
        endpoint: EndpointArgs,
    },
    /// Check collected signatures against the latest committee, and sum their stake. Sends nothing.
    Tally {
        #[clap(flatten)]
        votes: VoteArgs,
        #[clap(flatten)]
        endpoint: EndpointArgs,
    },
    /// Submit collected signatures that reach the quorum threshold, in one transaction you pay for: an
    /// execution of `submit_votes` while the next block is before consensus version V25, and a built-in
    /// transaction from V25.
    #[command(mut_arg("record", |arg| arg.help("The record to spend the fee from. Refused from consensus version V25: a built-in transaction pays its fee from the public balance")))]
    Submit {
        #[clap(flatten)]
        votes: VoteArgs,
        #[clap(long, default_value_t = DEFAULT_TRANSACTION_EXPIRES_IN, help = format!("{TRANSACTION_EXPIRES_IN_HELP}. It has no effect while the next block is before consensus version V25"))]
        transaction_expires_in: u32,
        #[clap(flatten)]
        options: Box<ExecuteOptions>,
    },
}

impl DeploymentFreeze {
    /// Runs the deployment freeze subcommand.
    pub fn parse<N: Network>(self) -> Result<String> {
        match self.command {
            DeploymentFreezeCommand::Status { endpoint } => status::<N>(&endpoint.endpoint),
            DeploymentFreezeCommand::Payload { action, duration, expires_in, endpoint } => {
                payload::<N>(&endpoint.endpoint, action, duration, expires_in)
            }
            DeploymentFreezeCommand::Tally { votes, endpoint } => {
                let (vote, entries) = (parse_vote::<N>(&votes.payload)?, read_signatures::<N>(&votes)?);
                let endpoint = endpoint_uri::<N>(&endpoint.endpoint)?;
                let next_height = fetch_height::<N>(&endpoint)?.saturating_add(1);
                Ok(tally_from_node::<N>(&endpoint, vote, entries, next_height)?.report())
            }
            DeploymentFreezeCommand::Submit { votes, transaction_expires_in, options } => {
                submit::<N>(&votes, *options, transaction_expires_in)
            }
        }
    }
}

/// The transaction that carries a submission of collected signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SubmissionForm {
    /// An execution of `aleo_protocol_controls.aleo/submit_votes`. It lists the committee, and counts every
    /// valid signature of a member.
    Execution,
    /// A `protocol_vote` built-in transaction. It carries the signatures that it counts, and at most
    /// `MAX_PROTOCOL_VOTE_ENTRIES` of them.
    Builtin,
}

impl SubmissionForm {
    /// Returns the form of a submission of deployment freeze votes for the block at `next_height`: the
    /// built-in transaction from `DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`, and the execution before it.
    /// The first block of that version accepts both forms, and no later block accepts the execution.
    fn of_freeze_votes<N: Network>(next_height: u32) -> Self {
        let carries_votes_in_builtin =
            N::CONSENSUS_VERSION(next_height).is_ok_and(|version| version >= DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION);
        match carries_votes_in_builtin {
            true => Self::Builtin,
            false => Self::Execution,
        }
    }

    /// Names the transaction, for a report.
    const fn name(self) -> &'static str {
        match self {
            Self::Execution => "an execution of `aleo_protocol_controls.aleo/submit_votes`",
            Self::Builtin => "a `protocol_vote` built-in transaction",
        }
    }
}

/// Parses a payload and checks it as the program will: the program's exact form, this network, and
/// a valid action and duration.
fn parse_vote<N: Network>(literal: &str) -> Result<FreezeVote> {
    let vote = FreezeVote::parse::<N>(literal)?;
    ensure!(vote.network_id == N::ID, "The payload is for network {}, not {}", vote.network_id, N::ID);
    vote.validate()?;
    Ok(vote)
}

/// Describes a vote's action.
fn describe(vote: &FreezeVote) -> String {
    match vote.action {
        ACTION_FREEZE => format!(
            "freeze deployments until {} blocks after the vote passes (a new freeze takes effect after {FREEZE_DELAY} blocks, so it is in force for {})",
            vote.duration,
            vote.duration.saturating_sub(FREEZE_DELAY)
        ),
        _ => "thaw".to_string(),
    }
}

/// Returns the nonce and the expiry height of a vote message.
const fn nonce_and_expiry(message: &ProtocolVoteMessage) -> (u64, u32) {
    match message {
        ProtocolVoteMessage::DeploymentFreeze(vote) => (vote.nonce, vote.expires),
        ProtocolVoteMessage::ProofSwitch(vote) => (vote.nonce, vote.expires),
    }
}

/// The result of checking collected signatures over a vote of type `V` against a committee.
#[derive(Debug)]
pub(super) struct Tally<N: Network, V> {
    pub(super) vote: V,
    /// What the vote does, for the report.
    description: String,
    /// The transaction that carries the submission. It decides which of the valid signatures count.
    pub(super) form: SubmissionForm,
    pub(super) committee: Committee<N>,
    /// The valid signatures from committee members, with each member's stake.
    pub(super) signed: SignedStake<N>,
    /// One line per signature that does not count, saying why.
    pub(super) problems: Vec<String>,
}

impl<N: Network, V: Copy + Into<ProtocolVoteMessage>> Tally<N, V> {
    /// Checks each signature over the vote against `committee`, as the node and the program do: it must
    /// come from a committee member and verify over the fields of the vote message; a member counts once,
    /// with the stake the committee gives it. `description` says what the vote does.
    pub(super) fn new(
        committee: Committee<N>,
        vote: V,
        description: String,
        form: SubmissionForm,
        entries: Vec<(Address<N>, Signature<N>)>,
    ) -> Result<Self> {
        // The fields `snarkos account sign --message` signs for the payload.
        let fields = vote.into().to_fields::<N>()?;
        let (signed, problems) = check_signatures(&committee, &fields, entries);
        Ok(Self { vote, description, form, committee, signed, problems })
    }

    /// Returns the signatures that the submission counts, largest stake first. An execution counts every
    /// valid signature. A built-in transaction carries the entries that it counts, and at most
    /// `MAX_PROTOCOL_VOTE_ENTRIES` of them. The node rejects a built-in transaction in which one entry is
    /// a duplicate, not a member, or does not verify, so the signatures that do not count are left out.
    pub(super) fn entries(&self) -> Vec<(Address<N>, Signature<N>, u64)> {
        let mut entries: Vec<_> =
            self.signed.iter().map(|(address, (signature, stake))| (*address, *signature, *stake)).collect();
        // The sort is stable, so members with equal stake keep the order of the signatures file.
        entries.sort_by_key(|(_, _, stake)| std::cmp::Reverse(*stake));
        if self.form == SubmissionForm::Builtin {
            entries.truncate(MAX_PROTOCOL_VOTE_ENTRIES);
        }
        entries
    }

    /// Returns the stake of the signatures that the submission counts, summed as the node sums it.
    pub(super) fn signed_stake(&self) -> u64 {
        self.entries().iter().fold(0u64, |sum, (_, _, stake)| sum.saturating_add(*stake))
    }

    pub(super) fn reaches_quorum(&self) -> bool {
        self.signed_stake() >= self.committee.quorum_threshold()
    }

    pub(super) fn report(&self) -> String {
        let (nonce, expires) = nonce_and_expiry(&self.vote.into());
        let mut lines = vec![format!("Vote: {} (nonce {nonce}, valid before block {expires})", self.description)];
        for (address, (_, stake)) in &self.signed {
            lines.push(format!("  signed: {address} ({stake} microcredits)"));
        }
        for problem in &self.problems {
            lines.push(format!("  ignored: {problem}"));
        }
        if self.form == SubmissionForm::Builtin && self.signed.len() > MAX_PROTOCOL_VOTE_ENTRIES {
            lines.push(format!(
                "  A submission carries at most {MAX_PROTOCOL_VOTE_ENTRIES} signatures: the {MAX_PROTOCOL_VOTE_ENTRIES} with the largest stake are counted"
            ));
        }
        lines.push(format!(
            "Signed stake: {} of {} (threshold {}): {}",
            self.signed_stake(),
            self.committee.total_stake(),
            self.committee.quorum_threshold(),
            if self.reaches_quorum() { "reaches the quorum threshold" } else { "below the quorum threshold" }
        ));
        lines.join("\n")
    }

    /// Fails, with the report, unless the signatures reach the quorum threshold.
    pub(super) fn ensure_quorum(&self) -> Result<()> {
        ensure!(
            self.reaches_quorum(),
            "{}\nThe signatures do not reach the quorum threshold; nothing was submitted",
            self.report()
        );
        Ok(())
    }

    /// Returns the built-in action that submits the counted signatures.
    pub(super) fn action(&self) -> Result<BuiltinAction<N>> {
        let entries = self.entries().into_iter().map(|(address, signature, _)| (address, signature)).collect();
        Ok(BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new(self.vote, entries)?)))
    }
}

/// Parses `<address> <signature>` lines. Blank lines and lines starting with `#` are skipped.
pub(super) fn parse_signature_lines<N: Network>(text: &str) -> Result<Vec<(Address<N>, Signature<N>)>> {
    text.lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(index, line)| {
            let mut words = line.split_whitespace();
            let (Some(address), Some(signature), None) = (words.next(), words.next(), words.next()) else {
                bail!("Line {}: expected `<address> <signature>`", index + 1);
            };
            let address = Address::from_str(address).map_err(|_| anyhow!("Line {}: invalid address", index + 1))?;
            let signature =
                Signature::from_str(signature).map_err(|_| anyhow!("Line {}: invalid signature", index + 1))?;
            Ok((address, signature))
        })
        .collect()
}

/// Checks each signature over the vote against `committee` (see [`Tally::new`]), for a submission in an
/// execution of `submit_votes`.
fn tally<N: Network>(
    committee: Committee<N>,
    vote: FreezeVote,
    entries: Vec<(Address<N>, Signature<N>)>,
) -> Result<Tally<N, FreezeVote>> {
    Tally::new(committee, vote, describe(&vote), SubmissionForm::Execution, entries)
}

/// The valid signatures from committee members, with each member's stake.
pub(super) type SignedStake<N> = IndexMap<Address<N>, (Signature<N>, u64)>;

/// Checks each signature over `fields` against `committee`: it must come from a committee member and
/// verify; a member counts once. Returns the valid signatures, and one line per signature that does not
/// count, saying why.
pub(super) fn check_signatures<N: Network>(
    committee: &Committee<N>,
    fields: &[Field<N>],
    entries: Vec<(Address<N>, Signature<N>)>,
) -> (SignedStake<N>, Vec<String>) {
    let mut signed = IndexMap::new();
    let mut problems = vec![];
    for (address, signature) in entries {
        if signed.contains_key(&address) {
            problems.push(format!("{address}: duplicate"));
            continue;
        }
        let Some((stake, _, _)) = committee.members().get(&address) else {
            problems.push(format!("{address}: not in the committee"));
            continue;
        };
        if signature.verify(&address, fields) {
            signed.insert(address, (signature, *stake));
        } else {
            problems.push(format!("{address}: the signature does not match the payload"));
        }
    }
    (signed, problems)
}

/// Reads the signatures file of the collected votes.
fn read_signatures<N: Network>(votes: &VoteArgs) -> Result<Vec<(Address<N>, Signature<N>)>> {
    let text =
        std::fs::read_to_string(&votes.signatures).with_context(|| format!("Failed to read {}", votes.signatures))?;
    parse_signature_lines::<N>(&text)
}

/// Checks the vote against the node's nonce and the height of the next block, and tallies the signatures
/// against the latest committee, for the form that a submission takes in that block. Fails if the payload is
/// not for the current nonce, or has expired by the next block.
fn tally_from_node<N: Network>(
    endpoint: &Uri,
    vote: FreezeVote,
    entries: Vec<(Address<N>, Signature<N>)>,
    next_height: u32,
) -> Result<Tally<N, FreezeVote>> {
    let nonce = fetch_nonce::<N>(endpoint, "0u8")?;
    ensure!(vote.nonce == nonce, "The payload is for nonce {}, but the current nonce is {nonce}", vote.nonce);
    ensure!(
        next_height < vote.expires,
        "The payload expired: it is valid before block {}, and the next block is {next_height}",
        vote.expires
    );
    let form = SubmissionForm::of_freeze_votes::<N>(next_height);
    Ok(Tally { form, ..tally(fetch_committee::<N>(endpoint)?, vote, entries)? })
}

/// Tallies the signatures, and sends them in the transaction that the next block accepts for them (see
/// [`SubmissionForm::of_freeze_votes`]). Refuses to send signatures short of the quorum threshold.
fn submit<N: Network>(votes: &VoteArgs, options: ExecuteOptions, transaction_expires_in: u32) -> Result<String> {
    let endpoint = endpoint_uri::<N>(&options.endpoint)?;
    let height = fetch_height::<N>(&endpoint)?;
    ensure_submissions_accepted::<N>(height)?;
    let next_height = height.saturating_add(1);
    match SubmissionForm::of_freeze_votes::<N>(next_height) {
        SubmissionForm::Execution => {
            let (vote, entries) = (parse_vote::<N>(&votes.payload)?, read_signatures::<N>(votes)?);
            let tally = tally_from_node::<N>(&endpoint, vote, entries, next_height)?;
            tally.ensure_quorum()?;
            let report = tally.report();
            let inputs = submission_inputs(&tally)?;
            // With `--wait`, this fails if the vote was rejected and only its fee was paid (for
            // example, when another vote changed the nonce first).
            let execution = Execute::new(
                PROTOCOL_CONTROLS_PROGRAM_ID.to_string(),
                SUBMIT_VOTES_FUNCTION.to_string(),
                inputs,
                options,
            )
            .parse::<N>()?;
            Ok(format!("{report}\n{execution}"))
        }
        SubmissionForm::Builtin => {
            let options = builtin_options::<N>(&options, transaction_expires_in)?;
            let (vote, entries) = (parse_vote::<N>(&votes.payload)?, read_signatures::<N>(votes)?);
            let tally = tally_from_node::<N>(&endpoint, vote, entries, next_height)?;
            submit_protocol_vote(&tally, &options, &endpoint, height)
        }
    }
}

/// Returns the options of the `protocol_vote` built-in transaction that carries a submission: the key, fee
/// and broadcast options of `options`, and the given expiry, in blocks from the latest block. Fails if
/// `--record` is set, since a built-in transaction pays its fee from the public balance of its signer.
fn builtin_options<N: Network>(options: &ExecuteOptions, expires_in: u32) -> Result<ProoflessOptions> {
    ensure!(
        options.record.is_none(),
        "--record cannot pay for this submission: from consensus version {}, the votes go in a `protocol_vote` built-in transaction, which pays its fee from the public balance of the signer. Remove --record; nothing was submitted",
        activation::<N>(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION)
    );
    ensure_transaction_expires_in(expires_in)?;
    Ok(ProoflessOptions {
        expires_in,
        private_key: options.private_key.clone(),
        private_key_file: options.private_key_file.clone(),
        dev_key: options.dev_key,
        endpoint: options.endpoint.clone(),
        priority_fee: options.priority_fee,
        broadcast: options.broadcast.clone(),
        dry_run: options.dry_run,
        store: options.store.clone(),
        store_format: options.store_format,
        wait: options.wait,
        timeout: options.timeout,
    })
}

/// Fails unless a built-in transaction that expires `expires_in` blocks after the latest block can enter
/// the next block.
pub(super) fn ensure_transaction_expires_in(expires_in: u32) -> Result<()> {
    ensure!(
        expires_in >= MIN_TRANSACTION_EXPIRES_IN,
        "--transaction-expires-in must be at least {MIN_TRANSACTION_EXPIRES_IN} blocks"
    );
    Ok(())
}

/// Sends the signatures that `tally` counts in one `protocol_vote` built-in transaction, which the key of
/// `options` signs and pays for, to the node at `endpoint`, whose latest height is `height`. Refuses to send
/// signatures short of the quorum threshold. Returns the report of the tally and the result of the submission.
pub(super) fn submit_protocol_vote<N: Network, V: Copy + Into<ProtocolVoteMessage>>(
    tally: &Tally<N, V>,
    options: &ProoflessOptions,
    endpoint: &Uri,
    height: u32,
) -> Result<String> {
    tally.ensure_quorum()?;
    let report = tally.report();

    let private_key = options.private_key::<N>()?;
    // The submission expires with the payload at the latest: the node rejects the vote from that block.
    let (_, payload_expires) = nonce_and_expiry(&tally.vote.into());
    let expires_at = height
        .checked_add(options.expires_in)
        .ok_or_else(|| anyhow!("--transaction-expires-in is too large"))?
        .min(payload_expires);
    // With `--wait`, this fails if the vote was rejected and only its fee was paid (for example, when
    // another vote changed the nonce first).
    let action = tally.action()?;
    let result =
        options.sign_and_send(endpoint, &private_key, action, expires_at, PROTOCOL_VOTE_OPERATION.to_string())?;
    Ok(format!("{report}\n{result}"))
}

/// Returns the inputs of `submit_votes` for the tallied signatures.
fn submission_inputs<N: Network>(tally: &Tally<N, FreezeVote>) -> Result<Vec<String>> {
    let (list, count) = committee_list(tally.committee.members().keys().copied())?;
    let (mask, signatures) = signed_slots(&list, |member| tally.signed.get(member).map(|(signature, _)| *signature))?;
    let inputs = submit_votes_inputs(&list, count, mask, &signatures, &tally.vote.literal())?;
    Ok(inputs.iter().map(ToString::to_string).collect())
}

/// Prints the payload for a vote on the current nonce.
fn payload<N: Network>(endpoint: &str, action: Action, duration: u32, expires_in: u32) -> Result<String> {
    let (action, duration) = match action {
        Action::Freeze => (ACTION_FREEZE, duration),
        Action::Thaw => (ACTION_THAW, 0),
    };
    // Check the action, duration and expiry before querying the node.
    FreezeVote { network_id: N::ID, action, duration, nonce: 0, expires: 0 }.validate()?;
    ensure!(
        expires_in >= MIN_EXPIRES_IN,
        "--expires-in must be at least {MIN_EXPIRES_IN} blocks, to leave time to collect and submit the signatures"
    );
    let endpoint = endpoint_uri::<N>(endpoint)?;
    let nonce = fetch_nonce::<N>(&endpoint, "0u8")?;
    let height = fetch_height::<N>(&endpoint)?;
    let expires = height.checked_add(expires_in).ok_or_else(|| anyhow!("--expires-in is too large"))?;
    let vote = FreezeVote { network_id: N::ID, action, duration, nonce, expires };
    let form = SubmissionForm::of_freeze_votes::<N>(height.saturating_add(1));
    Ok(format!(
        "{}\nAt the next block, `submit` sends the signatures in {}.",
        payload_instructions(&vote.literal(), N::ID),
        form.name()
    ))
}

/// The payload, and how a validator signs it. The sign command quotes the payload for a shell: a
/// payload that holds a single quote goes inside double quotes.
pub(super) fn payload_instructions(literal: &str, network: u16) -> String {
    let quote = if literal.contains('\'') { '"' } else { '\'' };
    [
        "Payload:".to_string(),
        format!("  {literal}"),
        String::new(),
        "Each validator signs it with its validator key:".to_string(),
        format!(
            "  snarkos account sign --network {network} --private-key-file <validator key file> --message {quote}{literal}{quote}"
        ),
        "and returns one line: `<validator address> <signature>`.".to_string(),
    ]
    .join("\n")
}

pub(super) fn endpoint_uri<N: Network>(endpoint: &str) -> Result<Uri> {
    Developer::parse_query::<N>(endpoint)?.endpoint.context("The endpoint must be a node URL, not a static query")
}

pub(super) fn fetch_committee<N: Network>(endpoint: &Uri) -> Result<Committee<N>> {
    Developer::http_get_json::<N, Committee<N>>(endpoint, "committee/latest")?
        .ok_or_else(|| anyhow!("The node returned 404 for the latest committee"))
}

/// Reads `aleo_protocol_controls.aleo/{mapping}[{key}]`.
pub(super) fn get_mapping_value<N: Network>(endpoint: &Uri, mapping: &str, key: &str) -> Result<Option<Value<N>>> {
    Developer::get_mapping_value(endpoint, PROTOCOL_CONTROLS_PROGRAM_ID, mapping, key)
}

pub(super) fn fetch_height<N: Network>(endpoint: &Uri) -> Result<u32> {
    Developer::http_get_json::<N, u32>(endpoint, "block/height/latest")?
        .ok_or_else(|| anyhow!("The node returned 404 for the latest height"))
}

/// Reads `aleo_protocol_controls.aleo/nonce[key]`, the vote nonce of a control, which is 0 until a vote on
/// that control passes.
pub(super) fn fetch_nonce<N: Network>(endpoint: &Uri, key: &str) -> Result<u64> {
    match get_mapping_value::<N>(endpoint, NONCE_MAPPING, key)? {
        Some(Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _))) => Ok(*nonce),
        Some(value) => bail!("Unexpected nonce value: {value}"),
        None => Ok(0),
    }
}

/// Describes when the given consensus version activates on this network.
pub(super) fn activation<N: Network>(version: ConsensusVersion) -> String {
    match N::CONSENSUS_HEIGHT(version) {
        Ok(activation) if activation != u32::MAX => format!("{version:?}, block {activation}"),
        _ => format!("{version:?}, once it is scheduled"),
    }
}

/// Fails unless the network accepts a submission in the block after the latest one, at `height`. The
/// program is built in, but nodes accept transactions that execute it only once the latest block is at the
/// freeze version. A built-in transaction needs no more than its own version in the next block.
fn ensure_submissions_accepted<N: Network>(height: u32) -> Result<()> {
    let form = SubmissionForm::of_freeze_votes::<N>(height.saturating_add(1));
    ensure!(
        form == SubmissionForm::Builtin || is_deployment_freeze_enforced::<N>(height),
        "{PROTOCOL_CONTROLS_PROGRAM_ID} accepts submissions from the block after the freeze version activates ({}); the latest block is {height}",
        activation::<N>(DEPLOYMENT_FREEZE_CONSENSUS_VERSION)
    );
    Ok(())
}

/// Prints the freeze, the nonce, and the committee's quorum threshold.
fn status<N: Network>(endpoint: &str) -> Result<String> {
    let endpoint = endpoint_uri::<N>(endpoint)?;
    let height = fetch_height::<N>(&endpoint)?;
    let mut lines = vec![format!("Latest height: {height}")];
    let freeze = get_mapping_value::<N>(&endpoint, FREEZE_MAPPING, "0u8")?
        .map(|value| FreezeWindow::from_value(&value))
        .transpose()?;
    let nonce = fetch_nonce::<N>(&endpoint, "0u8")?;
    let committee = fetch_committee::<N>(&endpoint)?;

    let next_height = height.saturating_add(1);
    if !is_deployment_freeze_enforced::<N>(height) {
        lines.push(format!(
            "The deployment freeze is not active yet: votes can be submitted from the block after {} activates",
            activation::<N>(DEPLOYMENT_FREEZE_CONSENSUS_VERSION)
        ));
    }
    lines.push(match freeze {
        Some(freeze) if freeze.is_frozen_at(next_height) => {
            format!("Deployments are frozen from block {} until block {} (exclusive)", freeze.start, freeze.end)
        }
        Some(freeze) if freeze.is_policy_active_at(next_height) => {
            format!("A freeze has passed: it starts at block {} and ends at block {}", freeze.start, freeze.end)
        }
        _ => "Deployments are not frozen".to_string(),
    });
    lines.push(format!("Vote nonce: {nonce}"));
    lines.push(format!(
        "Committee: {} members, stake {}; a vote needs signatures holding {}",
        committee.members().len(),
        committee.total_stake(),
        committee.quorum_threshold()
    ));
    lines.push("Votes are signed off chain; check collected signatures with `tally`.".to_string());
    lines.push(format!(
        "At the next block, `submit` sends them in {}.",
        SubmissionForm::of_freeze_votes::<N>(next_height).name()
    ));
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            proof_switch::tests::{UNIT, sample_committee, stub_node},
            transfer_public::build_transaction,
        },
        *,
    };
    use crate::commands::aleo_literal_to_fields;
    use snarkvm::{
        ledger::block::Transaction,
        prelude::{FromBytes, MainnetV0, PrivateKey, TestRng, ToBytes, Uniform},
        synthesizer::process::aleo_protocol_controls::{COMMITTEE_LIST_LENGTH, filler_signature},
    };

    use std::io::Write;

    type CurrentNetwork = MainnetV0;

    /// Returns the first height at which a `protocol_vote` built-in transaction carries the vote.
    fn first_builtin_height() -> u32 {
        CurrentNetwork::CONSENSUS_HEIGHT(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION).unwrap()
    }

    /// Returns the routes of a node at the given height, with the given vote nonce of the freeze and the given
    /// committee, and with no freeze window.
    fn node_routes(height: u32, nonce: u64, committee: &Committee<CurrentNetwork>) -> Vec<(String, String)> {
        let nonce = Value::<CurrentNetwork>::from_str(&format!("{nonce}u64")).unwrap();
        vec![
            ("block/height/latest".to_string(), height.to_string()),
            (format!("mapping/{FREEZE_MAPPING}/0u8"), "null".to_string()),
            (format!("mapping/{NONCE_MAPPING}/0u8"), serde_json::to_string(&nonce).unwrap()),
            ("committee/latest".to_string(), serde_json::to_string(committee).unwrap()),
        ]
    }

    /// Runs `snarkos developer deployment-freeze` with the given arguments, as the command line does.
    fn run(args: &[&str]) -> Result<String> {
        use crate::commands::CLI;
        CLI::try_parse_from([&["snarkos", "developer", "deployment-freeze"], args].concat())?.command.parse()
    }

    /// Returns the options of `submit` that the command line gives for the given arguments, with a
    /// developer key and `--dry-run`.
    fn submit_options(args: &[&str]) -> (Box<ExecuteOptions>, u32) {
        use crate::commands::{CLI, Command, DeveloperCommand};
        let base = ["snarkos", "developer", "deployment-freeze", "submit", "--signatures", "v", "--payload", "{}"];
        let cli = CLI::try_parse_from([&base[..], &["--dev-key", "0", "--dry-run"], args].concat()).unwrap();
        let Command::Developer(developer) = cli.command else { panic!("expected a developer command") };
        let DeveloperCommand::DeploymentFreeze(freeze) = developer.command else {
            panic!("expected deployment-freeze")
        };
        let DeploymentFreezeCommand::Submit { options, transaction_expires_in, .. } = freeze.command else {
            panic!("expected submit")
        };
        (options, transaction_expires_in)
    }

    fn sample_vote() -> FreezeVote {
        FreezeVote {
            network_id: CurrentNetwork::ID,
            action: ACTION_FREEZE,
            duration: DEFAULT_FREEZE_DURATION,
            nonce: 3,
            expires: 1_000_000,
        }
    }

    #[test]
    fn test_parse_vote() {
        let vote = sample_vote();
        let literal = vote.literal();
        assert_eq!(parse_vote::<CurrentNetwork>(&literal).unwrap(), vote);
        // The instructions quote the literal in the sign command.
        let instructions = payload_instructions(&literal, CurrentNetwork::ID);
        assert!(instructions.contains(&format!("--message '{literal}'")));
        // Another network, or an action or duration the program refuses, is refused.
        let testnet = FreezeVote { network_id: 1, ..vote }.literal();
        assert!(parse_vote::<CurrentNetwork>(&testnet).is_err());
        let short = FreezeVote { duration: FREEZE_DELAY, ..vote }.literal();
        assert!(parse_vote::<CurrentNetwork>(&short).is_err());
        let thaw = FreezeVote { action: ACTION_THAW, duration: 0, ..vote };
        assert_eq!(describe(&parse_vote::<CurrentNetwork>(&thaw.literal()).unwrap()), "thaw");
    }

    /// The literal `payload` prints, signed by `snarkos account sign --message`, verifies as the program
    /// and `tally` check it.
    #[test]
    fn test_account_sign_signature_verifies() {
        use crate::commands::CLI;
        let rng = &mut TestRng::default();
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let address = Address::try_from(&private_key).unwrap();
        let literal = sample_vote().literal();
        let private_key_string = private_key.to_string();
        let cli = CLI::try_parse_from([
            "snarkos",
            "account",
            "sign",
            "--private-key",
            private_key_string.as_str(),
            "--message",
            literal.as_str(),
        ])
        .unwrap();
        let signature = Signature::<CurrentNetwork>::from_str(cli.command.parse().unwrap().trim()).unwrap();
        assert!(signature.verify(&address, &aleo_literal_to_fields::<CurrentNetwork>(&literal).unwrap()));
        // The line a validator returns parses.
        let lines =
            parse_signature_lines::<CurrentNetwork>(&format!("# collected\n\n{address} {signature}\n")).unwrap();
        assert_eq!(lines, vec![(address, signature)]);
        assert!(parse_signature_lines::<CurrentNetwork>(&format!("{address}")).is_err());
        assert!(parse_signature_lines::<CurrentNetwork>(&format!("{address} {signature} extra")).is_err());
    }

    #[test]
    fn test_tally() {
        let rng = &mut TestRng::default();
        // Five members with stakes 10, 20, 30, 40, 50 (scaled to the minimum stake): total 150, threshold 101.
        let unit = 1_000_000_000_000u64;
        let keys: Vec<_> = (0..5).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
        let addresses: Vec<_> = keys.iter().map(|key| Address::try_from(key).unwrap()).collect();
        let members: IndexMap<_, _> = addresses
            .iter()
            .enumerate()
            .map(|(index, address)| (*address, ((index as u64 + 1) * 10 * unit, true, 0u8)))
            .collect();
        let committee = Committee::<CurrentNetwork>::new(1, members).unwrap();
        assert_eq!(committee.quorum_threshold(), 100 * unit + 1);
        let vote = sample_vote();
        let fields = aleo_literal_to_fields::<CurrentNetwork>(&vote.literal()).unwrap();
        let sign = |index: usize, rng: &mut TestRng| (addresses[index], keys[index].sign(&fields, rng).unwrap());

        // Members 1, 2 and 3 hold 90: below the threshold. A duplicate, a signature by the wrong key,
        // and a non-member are reported and do not count.
        let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let outsider_address = Address::try_from(&outsider).unwrap();
        let entries = vec![
            sign(1, rng),
            sign(2, rng),
            sign(3, rng),
            sign(1, rng),
            (addresses[4], keys[0].sign(&fields, rng).unwrap()),
            (outsider_address, outsider.sign(&fields, rng).unwrap()),
        ];
        let result = tally(committee.clone(), vote, entries).unwrap();
        assert_eq!(result.signed_stake(), 90 * unit);
        assert_eq!(result.problems.len(), 3, "{:?}", result.problems);
        assert!(!result.reaches_quorum());
        assert!(result.report().contains("below the quorum threshold"));

        // Members 1, 2, 3 and 4 hold 140: the threshold is reached, and the inputs set their slots.
        let entries = (1..5).map(|index| sign(index, rng)).collect();
        let result = tally(committee, vote, entries).unwrap();
        assert_eq!(result.signed_stake(), 140 * unit);
        assert!(result.reaches_quorum());
        let inputs = submission_inputs(&result).unwrap();
        assert_eq!(inputs.len(), 5);
        assert_eq!(inputs[1], "5u32");
        let mask = u64::from_str(inputs[2].trim_end_matches("u64")).unwrap();
        let (list, _) = committee_list(addresses.iter().copied()).unwrap();
        for (slot, address) in list.iter().enumerate().take(5) {
            assert_eq!(mask & (1 << slot) != 0, *address != addresses[0], "slot {slot}");
        }
        assert_eq!(mask >> 5, 0);
        // Every input parses as the program's types.
        let signatures = Value::<CurrentNetwork>::from_str(&inputs[3]).unwrap();
        assert!(
            matches!(signatures, Value::Plaintext(Plaintext::Array(ref elements, _)) if elements.len() == COMMITTEE_LIST_LENGTH)
        );
        assert_eq!(FreezeVote::parse::<CurrentNetwork>(&inputs[4]).unwrap(), vote);
    }

    #[test]
    fn test_parse_commands() {
        use crate::commands::{CLI, Command, DeveloperCommand};
        let parse =
            |args: &[&str]| CLI::try_parse_from([&["snarkos", "developer", "deployment-freeze"], args].concat());
        let cli = parse(&["payload", "--action", "freeze", "--endpoint", "http://localhost:3030"]).unwrap();
        let Command::Developer(developer) = cli.command else { panic!("expected a developer command") };
        let DeveloperCommand::DeploymentFreeze(freeze) = developer.command else {
            panic!("expected deployment-freeze")
        };
        let DeploymentFreezeCommand::Payload { action, duration, expires_in, .. } = freeze.command else {
            panic!("expected payload")
        };
        assert_eq!((action, duration, expires_in), (Action::Freeze, DEFAULT_FREEZE_DURATION, DEFAULT_EXPIRES_IN));
        assert!(parse(&["payload", "--action", "thaw"]).is_ok());
        assert!(parse(&["payload"]).is_err());
        assert!(parse(&["tally", "--signatures", "votes.txt", "--payload", "{}"]).is_ok());
        // Submit needs a key and a mode, as `execute` does.
        assert!(parse(&["submit", "--signatures", "votes.txt", "--payload", "{}", "--dry-run"]).is_err());
        let cli = parse(&[
            "submit",
            "--signatures",
            "votes.txt",
            "--payload",
            "{}",
            "--private-key-file",
            "key",
            "--broadcast",
        ])
        .unwrap();
        let Command::Developer(developer) = cli.command else { panic!("expected a developer command") };
        let DeveloperCommand::DeploymentFreeze(freeze) = developer.command else {
            panic!("expected deployment-freeze")
        };
        let DeploymentFreezeCommand::Submit { options, .. } = freeze.command else { panic!("expected submit") };
        assert_eq!(options.private_key_file.as_deref(), Some("key"));
        assert!(parse(&["status"]).is_ok());
    }

    /// A payload that expires too soon is refused before the node is queried.
    #[test]
    fn test_payload_refuses_a_short_expiry() {
        let error = payload::<CurrentNetwork>(
            "http://127.0.0.1:1",
            Action::Freeze,
            DEFAULT_FREEZE_DURATION,
            MIN_EXPIRES_IN - 1,
        )
        .unwrap_err();
        assert!(error.to_string().contains("--expires-in"), "{error}");
    }

    /// A submission is a built-in transaction from the first block of the version of the vote, and an
    /// execution of `submit_votes` in every block before it.
    #[test]
    fn test_submission_form_changes_at_the_vote_version() {
        assert_eq!(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION, ConsensusVersion::V25);
        let form = SubmissionForm::of_freeze_votes::<CurrentNetwork>;
        let first = first_builtin_height();
        assert_eq!(form(0), SubmissionForm::Execution);
        assert_eq!(form(first - 1), SubmissionForm::Execution);
        assert_eq!(form(first), SubmissionForm::Builtin);
        assert_eq!(form(first.saturating_add(1)), SubmissionForm::Builtin);
        assert_eq!(form(u32::MAX), SubmissionForm::Builtin);
    }

    /// Before the version of the vote, `tally`, `status` and `payload` report a submission in an execution, and
    /// `submit` takes `--record` and ignores `--transaction-expires-in`. `tally` reports as [`tally`] does.
    #[test]
    fn test_commands_before_the_vote_version() {
        let rng = &mut TestRng::default();
        let (keys, addresses, committee) = sample_committee(3, rng);
        // The payload is valid in every block before the version of the vote.
        let vote = FreezeVote { expires: first_builtin_height(), ..sample_vote() };
        let literal = vote.literal();
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let entries: Vec<_> = (0..3).map(|index| (addresses[index], keys[index].sign(&fields, rng).unwrap())).collect();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for (address, signature) in &entries {
            writeln!(file, "{address} {signature}").unwrap();
        }
        let signatures = file.path().to_str().unwrap();
        // The next block is the last one before the version of the vote.
        let height = first_builtin_height() - 2;
        let stub = || stub_node(node_routes(height, vote.nonce, &committee)).0;
        let execution = "an execution of `aleo_protocol_controls.aleo/submit_votes`";

        let output = run(&["tally", "--signatures", signatures, "--payload", &literal, "--endpoint", &stub()]).unwrap();
        let expected = tally(committee.clone(), vote, entries.clone()).unwrap();
        assert_eq!(expected.form, SubmissionForm::Execution);
        assert_eq!(output, expected.report());
        assert!(output.ends_with("reaches the quorum threshold"), "{output}");

        let output = run(&["status", "--endpoint", &stub()]).unwrap();
        assert_eq!(
            output.lines().last(),
            Some(format!("At the next block, `submit` sends them in {execution}.").as_str())
        );
        let (url, _) = stub_node(node_routes(height - 100, vote.nonce, &committee));
        let output = run(&["payload", "--action", "thaw", "--expires-in", "100", "--endpoint", &url]).unwrap();
        let last = format!("At the next block, `submit` sends the signatures in {execution}.");
        assert_eq!(output.lines().last(), Some(last.as_str()), "{output}");
        let thaw = FreezeVote { action: ACTION_THAW, duration: 0, expires: height, ..vote };
        assert_eq!(output.lines().nth(1), Some(format!("  {}", thaw.literal()).as_str()), "{output}");

        // `submit` refuses neither option, and reads the signatures file next.
        let args = ["submit", "--signatures", "no-such-file", "--payload", &literal, "--dev-key", "0", "--dry-run"];
        let options = ["--record", "{}", "--transaction-expires-in", "1", "--endpoint", &stub()];
        let error = run(&[&args[..], &options[..]].concat()).unwrap_err();
        assert!(error.to_string().contains("Failed to read no-such-file"), "{error:#}");
    }

    /// From the version of the vote, `status` reports a submission in a built-in transaction, and `submit`
    /// refuses `--record` and a `--transaction-expires-in` below the minimum, before it reads the votes. The
    /// first block of the version takes the built-in transaction.
    #[test]
    fn test_commands_from_the_vote_version() {
        let (_, _, committee) = sample_committee(3, &mut TestRng::default());
        let literal = sample_vote().literal();
        // The next block is the first one of the version of the vote.
        let height = first_builtin_height() - 1;
        let stub = || stub_node(node_routes(height, 3, &committee));

        let output = run(&["status", "--endpoint", &stub().0]).unwrap();
        let last = "At the next block, `submit` sends them in a `protocol_vote` built-in transaction.";
        assert_eq!(output.lines().last(), Some(last), "{output}");

        let args = ["submit", "--signatures", "no-such-file", "--payload", &literal, "--dev-key", "0", "--dry-run"];
        let (url, requested) = stub();
        let error = run(&[&args[..], &["--record", "{}", "--endpoint", &url]].concat()).unwrap_err().to_string();
        assert!(error.contains("--record cannot pay for this submission"), "{error}");
        assert!(error.contains("`protocol_vote` built-in transaction"), "{error}");
        // The node is asked for its height only.
        let requested: Vec<_> = requested.try_iter().collect();
        assert!(requested.len() == 1 && requested[0].ends_with("block/height/latest"), "{requested:?}");
        let error =
            run(&[&args[..], &["--transaction-expires-in", "1", "--endpoint", &stub().0]].concat()).unwrap_err();
        assert!(error.to_string().contains("--transaction-expires-in must be at least 2 blocks"), "{error}");
        // Without them, `submit` reads the signatures file next.
        let error = run(&[&args[..], &["--endpoint", &stub().0]].concat()).unwrap_err();
        assert!(error.to_string().contains("Failed to read no-such-file"), "{error:#}");
    }

    /// The options of the built-in transaction are the key, fee and broadcast options of `submit`, with the
    /// expiry of the transaction. `--record` and an expiry below the minimum are refused.
    #[test]
    fn test_builtin_options() {
        let (options, expires_in) = submit_options(&["--priority-fee", "7", "--endpoint", "http://localhost:3030"]);
        assert_eq!(expires_in, DEFAULT_TRANSACTION_EXPIRES_IN);
        let builtin = builtin_options::<CurrentNetwork>(&options, expires_in).unwrap();
        assert_eq!(builtin.expires_in, DEFAULT_TRANSACTION_EXPIRES_IN);
        assert_eq!((builtin.dev_key, builtin.priority_fee, builtin.dry_run), (Some(0), 7, true));
        assert_eq!(builtin.endpoint, "http://localhost:3030");
        assert!(builtin.broadcast.is_none() && builtin.store.is_none() && !builtin.wait);
        assert_eq!(
            builtin.private_key::<CurrentNetwork>().unwrap(),
            crate::helpers::dev::get_development_key::<CurrentNetwork>(0).unwrap()
        );

        let (options, expires_in) = submit_options(&["--transaction-expires-in", "2"]);
        assert_eq!(builtin_options::<CurrentNetwork>(&options, expires_in).unwrap().expires_in, 2);
        assert!(builtin_options::<CurrentNetwork>(&options, MIN_TRANSACTION_EXPIRES_IN - 1).is_err());
        let (options, expires_in) = submit_options(&["--record", "{}"]);
        let error = builtin_options::<CurrentNetwork>(&options, expires_in).unwrap_err().to_string();
        assert!(error.contains("--record cannot pay for this submission") && error.contains("V25"), "{error}");
    }

    /// The help of `submit` says which transaction carries the submission, and what `--record` and
    /// `--transaction-expires-in` do in each.
    #[test]
    fn test_submit_help_names_both_forms() {
        use crate::commands::CLI;
        use clap::CommandFactory;
        let mut cli = CLI::command();
        let freeze = cli.find_subcommand_mut("developer").unwrap().find_subcommand_mut("deployment-freeze").unwrap();
        let help = freeze.find_subcommand_mut("submit").unwrap().render_long_help().to_string();
        // The help is wrapped, so compare without whitespace.
        let squeezed: String = help.split_whitespace().collect();
        for text in [
            "an execution of `submit_votes` while the next block is before consensus version V25, and a built-in transaction from V25",
            "Refused from consensus version V25",
            "The submission never outlives the payload. It has no effect while the next block is before consensus version V25",
            "[default: 300]",
        ] {
            assert!(squeezed.contains(&text.split_whitespace().collect::<String>()), "{text}: {help}");
        }
    }

    /// The built-in transaction carries the vote message and the signatures that count: valid, of committee
    /// members, each once, largest stake first. The node verifies them over the fields of the vote message.
    #[test]
    fn test_builtin_submission_carries_the_counted_signatures() {
        let rng = &mut TestRng::default();
        // Five members with stakes 10, 20, 30, 40, 50: total 150, threshold 101.
        let (keys, addresses, committee) = sample_committee(5, rng);
        let vote = sample_vote();
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        assert_eq!(fields, aleo_literal_to_fields::<CurrentNetwork>(&vote.literal()).unwrap());
        let sign = |index: usize, rng: &mut TestRng| (addresses[index], keys[index].sign(&fields, rng).unwrap());
        let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        // Members 1, 3 and 2 hold 90. A duplicate, a signature by the wrong key, and a non-member do not count.
        let mut entries = vec![
            sign(1, rng),
            sign(3, rng),
            sign(1, rng),
            (addresses[4], keys[0].sign(&fields, rng).unwrap()),
            sign(2, rng),
            (Address::try_from(&outsider).unwrap(), outsider.sign(&fields, rng).unwrap()),
        ];
        let builtin = |entries: Vec<_>| Tally {
            form: SubmissionForm::Builtin,
            ..tally(committee.clone(), vote, entries).unwrap()
        };
        let result = builtin(entries.clone());
        assert_eq!((result.signed_stake(), result.problems.len()), (90 * UNIT, 3));
        let error = result.ensure_quorum().unwrap_err().to_string();
        assert!(error.contains("below the quorum threshold") && error.contains("nothing was submitted"), "{error}");

        // With member 0, the signers hold 100, one short of the threshold. With member 4, they reach it.
        entries.push(sign(0, rng));
        assert!(builtin(entries.clone()).ensure_quorum().is_err());
        entries.push(sign(4, rng));
        let result = builtin(entries);
        assert_eq!(result.signed_stake(), 150 * UNIT);
        result.ensure_quorum().unwrap();
        let payer = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let (genesis, state_root) =
            (Field::<CurrentNetwork>::from_u64(1).into(), Field::<CurrentNetwork>::from_u64(2).into());
        let transaction = build_transaction::<CurrentNetwork, _>(
            &payer,
            result.action().unwrap(),
            0,
            genesis,
            state_root,
            420,
            [9; 32],
            rng,
        )
        .unwrap();
        // The submission survives its byte and JSON forms.
        let wire = transaction.to_bytes_le().unwrap();
        assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).unwrap(), transaction);
        assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&transaction.to_string()).unwrap(), transaction);
        let signed = transaction.builtin().unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.body.header.signer, Address::try_from(&payer).unwrap());
        assert_eq!(signed.body.header.base_fee, signed.body.minimum_base_fee().unwrap());
        assert_eq!(signed.body.action.function_name(), "protocol_vote");
        let BuiltinAction::ProtocolVote(protocol_vote) = &signed.body.action;
        assert_eq!(protocol_vote.vote, ProtocolVoteMessage::DeploymentFreeze(vote));
        assert_eq!(protocol_vote.vote.control_key(), 0);
        // It lists the signers only, each once, by stake.
        let listed: Vec<_> = protocol_vote.entries.iter().map(|(address, _)| *address).collect();
        assert_eq!(listed, vec![addresses[4], addresses[3], addresses[2], addresses[1], addresses[0]]);
        let carried_fields = protocol_vote.vote.to_fields::<CurrentNetwork>().unwrap();
        assert_eq!(carried_fields, fields);
        assert!(protocol_vote.entries.iter().all(|(address, signature)| signature.verify(address, &carried_fields)));
        // A signature does not verify over another vote.
        let thaw = FreezeVote { action: ACTION_THAW, duration: 0, ..vote };
        let (address, signature) = protocol_vote.entries[0];
        assert!(!signature.verify(&address, &thaw.to_fields::<CurrentNetwork>().unwrap()));
    }

    /// An execution counts every valid signature. A built-in transaction counts and carries the
    /// `MAX_PROTOCOL_VOTE_ENTRIES` with the largest stake, and the report says so.
    #[test]
    fn test_tally_counts_as_the_form_of_the_submission() {
        let rng = &mut TestRng::default();
        let (_, _, committee) = sample_committee(3, rng);
        // One signer more than a built-in transaction carries. Signer `i` holds `i + 1` microcredits. No
        // committee of the network is that large, so the tally is put together here.
        let num_signers = MAX_PROTOCOL_VOTE_ENTRIES + 1;
        let signature = filler_signature::<CurrentNetwork>().unwrap();
        let signed: SignedStake<CurrentNetwork> =
            (1..=num_signers as u64).map(|stake| (Address::rand(rng), (signature, stake))).collect();
        let total: u64 = (1..=num_signers as u64).sum();
        let of_form = |form| Tally {
            vote: sample_vote(),
            description: describe(&sample_vote()),
            form,
            committee: committee.clone(),
            signed: signed.clone(),
            problems: vec![],
        };
        let limit = "A submission carries at most 64 signatures: the 64 with the largest stake are counted";

        let execution = of_form(SubmissionForm::Execution);
        assert_eq!((execution.entries().len(), execution.signed_stake()), (num_signers, total));
        assert!(!execution.report().contains(limit), "{}", execution.report());

        let builtin = of_form(SubmissionForm::Builtin);
        let entries = builtin.entries();
        assert_eq!((entries.len(), builtin.signed_stake()), (MAX_PROTOCOL_VOTE_ENTRIES, total - 1));
        assert!(entries.windows(2).all(|pair| pair[0].2 > pair[1].2));
        assert!(builtin.report().contains(limit), "{}", builtin.report());
        assert!(builtin.report().contains(&format!("Signed stake: {} of", total - 1)), "{}", builtin.report());
        let BuiltinAction::ProtocolVote(protocol_vote) = builtin.action().unwrap();
        let carried: Vec<_> = entries.iter().map(|(address, signature, _)| (*address, *signature)).collect();
        assert_eq!(protocol_vote.entries, carried);
    }
}
