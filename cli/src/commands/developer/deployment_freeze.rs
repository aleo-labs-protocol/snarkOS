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
    Execute,
    ExecuteOptions,
    protocol_vote::{
        DEFAULT_EXPIRES_IN,
        EndpointArgs,
        MIN_EXPIRES_IN,
        SubmissionForm,
        TRANSACTION_EXPIRES_IN_HELP,
        Tally,
        VoteArgs,
        activation,
        endpoint_uri,
        fetch_committee,
        fetch_height,
        fetch_nonce,
        get_mapping_value,
        parse_signature_lines,
        payload_instructions,
        submit_protocol_vote,
    },
    transfer_public::{DEFAULT_TRANSACTION_EXPIRES_IN, SignedOptions, ensure_transaction_expires_in},
};

use snarkvm::{
    console::account::{AccountSignature, Identity},
    ledger::committee::Committee,
    prelude::Network,
    synthesizer::process::aleo_protocol_controls::{
        ACTION_FREEZE,
        ACTION_THAW,
        DEPLOYMENT_FREEZE_CONSENSUS_VERSION,
        DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
        FREEZE_DELAY,
        FREEZE_MAPPING,
        FreezeVote,
        FreezeWindow,
        PROTOCOL_CONTROLS_PROGRAM_ID,
        SUBMIT_VOTES_FUNCTION,
        committee_list,
        is_deployment_freeze_enforced,
        signed_slots,
        submit_votes_inputs,
    },
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(test)]
use snarkvm::prelude::{Address, Signature};
use ureq::http::Uri;

/// The default freeze duration, in blocks (about one day), counted from the block that passes the vote.
pub const DEFAULT_FREEZE_DURATION: u32 = 28_800;

/// Prepares, tallies and submits signed votes on the deployment freeze (`aleo_protocol_controls.aleo`),
/// or shows it.
///
/// Each validator uses `sign` with its bonded key and the literal printed by `payload`.
/// Anyone can collect the output lines, check them with `tally`, and submit them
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

#[derive(Debug, Subcommand)]
enum DeploymentFreezeCommand {
    /// Sign a vote payload with a validator key file.
    Sign {
        #[arg(long)]
        payload: String,
        #[command(flatten)]
        key: super::transfer_public::KeyFile,
    },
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
        #[command(flatten)]
        details: super::transfer_public::KeyDetails,
    },
}

impl DeploymentFreeze {
    /// Runs the deployment freeze subcommand.
    pub fn parse<N: Network>(self) -> Result<String> {
        match self.command {
            DeploymentFreezeCommand::Sign { payload, key } => key.sign_vote::<N>(&parse_vote::<N>(&payload)?.into()),
            DeploymentFreezeCommand::Status { endpoint } => status::<N>(&endpoint.endpoint),
            DeploymentFreezeCommand::Payload { action, duration, expires_in, endpoint } => {
                payload::<N>(&endpoint.endpoint, action, duration, expires_in)
            }
            DeploymentFreezeCommand::Tally { votes, endpoint } => {
                let (vote, entries) = read_votes::<N>(&votes)?;
                let endpoint = endpoint_uri::<N>(&endpoint.endpoint)?;
                let next_height = fetch_height::<N>(&endpoint)?.saturating_add(1);
                let form = SubmissionForm::of_freeze_votes::<N>(next_height);
                Ok(tally_from_node::<N>(&endpoint, vote, entries, next_height, form)?.report())
            }
            DeploymentFreezeCommand::Submit { votes, transaction_expires_in, options, details } => {
                submit::<N>(&votes, *options, transaction_expires_in, details)
            }
        }
    }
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

/// Checks each signature over the vote against `committee` (see [`Tally::new`]), for a submission in the
/// given form.
fn tally<N: Network>(
    committee: Committee<N>,
    vote: FreezeVote,
    form: SubmissionForm,
    entries: Vec<(Identity<N>, AccountSignature<N>)>,
) -> Result<Tally<N>> {
    Tally::new(committee, vote, describe(&vote), form, entries)
}

/// Parses the payload of the collected votes, then reads their signatures file.
#[allow(clippy::type_complexity)]
fn read_votes<N: Network>(votes: &VoteArgs) -> Result<(FreezeVote, Vec<(Identity<N>, AccountSignature<N>)>)> {
    let vote = parse_vote::<N>(&votes.payload)?;
    let text =
        std::fs::read_to_string(&votes.signatures).with_context(|| format!("Failed to read {}", votes.signatures))?;
    Ok((vote, parse_signature_lines::<N>(&text)?))
}

/// Checks the vote against the node's nonce and the height of the next block, and tallies the signatures
/// against the latest committee, for a submission in the given form. Fails if the payload is not for the
/// current nonce, or has expired by the next block.
fn tally_from_node<N: Network>(
    endpoint: &Uri,
    vote: FreezeVote,
    entries: Vec<(Identity<N>, AccountSignature<N>)>,
    next_height: u32,
    form: SubmissionForm,
) -> Result<Tally<N>> {
    let nonce = fetch_nonce::<N>(endpoint, "0u8")?;
    ensure!(vote.nonce == nonce, "The payload is for nonce {}, but the current nonce is {nonce}", vote.nonce);
    ensure!(
        next_height < vote.expires,
        "The payload expired: it is valid before block {}, and the next block is {next_height}",
        vote.expires
    );
    tally(fetch_committee::<N>(endpoint)?, vote, form, entries)
}

/// Tallies the signatures, and sends them in the transaction that the next block accepts for them (see
/// [`SubmissionForm::of_freeze_votes`]). Refuses to send signatures short of the quorum threshold.
fn submit<N: Network>(
    votes: &VoteArgs,
    options: ExecuteOptions,
    transaction_expires_in: u32,
    details: super::transfer_public::KeyDetails,
) -> Result<String> {
    let endpoint = endpoint_uri::<N>(&options.endpoint)?;
    let height = fetch_height::<N>(&endpoint)?;
    let next_height = height.saturating_add(1);
    let form = SubmissionForm::of_freeze_votes::<N>(next_height);
    match form {
        SubmissionForm::Execution => {
            ensure!(details.is_legacy(), "A legacy submission requires a legacy payer");
            ensure_submissions_accepted::<N>(height)?;
            let (vote, entries) = read_votes::<N>(votes)?;
            let tally = tally_from_node::<N>(&endpoint, vote, entries, next_height, form)?;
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
            let mut options = builtin_options::<N>(&options, transaction_expires_in)?;
            options.details = details;
            let (vote, entries) = read_votes::<N>(votes)?;
            let tally = tally_from_node::<N>(&endpoint, vote, entries, next_height, form)?;
            submit_protocol_vote(&tally, &options, &endpoint, height)
        }
    }
}

/// Returns the options of the `protocol_vote` built-in transaction that carries a submission: the key, fee
/// and broadcast options of `options`, and the given expiry, in blocks from the latest block. Fails if
/// `--record` is set, since a built-in transaction pays its fee from the public balance of its signer.
fn builtin_options<N: Network>(options: &ExecuteOptions, expires_in: u32) -> Result<SignedOptions> {
    // Every option is named, so that a new one is either carried over or refused here.
    let ExecuteOptions {
        private_key,
        private_key_file,
        dev_key,
        endpoint,
        priority_fee,
        record,
        broadcast,
        dry_run,
        store,
        store_format,
        wait,
        timeout,
    } = options;
    ensure!(
        record.is_none(),
        "--record cannot pay for this submission: from consensus version {}, the votes go in a `protocol_vote` built-in transaction, which pays its fee from the public balance of the signer. Remove --record; nothing was submitted",
        activation::<N>(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION)
    );
    ensure_transaction_expires_in(expires_in, "--transaction-expires-in")?;
    Ok(SignedOptions {
        details: Default::default(),
        expires_at: None,
        expires_in,
        private_key: private_key.clone(),
        private_key_file: private_key_file.clone(),
        dev_key: *dev_key,
        endpoint: endpoint.clone(),
        priority_fee: *priority_fee,
        broadcast: broadcast.clone(),
        dry_run: *dry_run,
        store: store.clone(),
        store_format: *store_format,
        wait: *wait,
        timeout: *timeout,
    })
}

/// Returns the inputs of `submit_votes` for the tallied signatures.
fn submission_inputs<N: Network>(tally: &Tally<N>) -> Result<Vec<String>> {
    let (list, count) =
        committee_list(tally.committee.members().keys().map(|member| member.legacy()).collect::<Result<Vec<_>>>()?)?;
    let (mask, signatures) = signed_slots(&list, |member| {
        tally.signed.get(&Identity::Old(*member)).and_then(|(signature, _)| match signature {
            AccountSignature::Old(s) => Some(*s),
            AccountSignature::New(_) => None,
        })
    })?;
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
        payload_instructions(vote.into(), form),
        form.name()
    ))
}

/// Fails unless the network accepts a submission in an execution of `submit_votes` now, with the latest
/// block at `height`. The program is built in, but nodes accept transactions that execute it only once the
/// latest block is at the freeze version.
fn ensure_submissions_accepted<N: Network>(height: u32) -> Result<()> {
    ensure!(
        is_deployment_freeze_enforced::<N>(height),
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
        super::protocol_vote::tests::{UNIT, sample_committee, sample_submission, stub_node},
        *,
    };
    use crate::commands::aleo_literal_to_fields;
    use indexmap::IndexMap;
    use snarkvm::{
        ledger::block::{BuiltinAction, Transaction},
        prelude::{ConsensusVersion, FromBytes, MainnetV0, Plaintext, PrivateKey, TestRng, ToBytes, Value},
        synthesizer::process::aleo_protocol_controls::{COMMITTEE_LIST_LENGTH, NONCE_MAPPING, ProtocolVoteMessage},
    };

    use std::{io::Write, str::FromStr};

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
        let instructions = payload_instructions(vote.into(), SubmissionForm::Builtin);
        assert!(instructions.contains(&format!("--payload '{literal}'")));
        assert!(instructions.contains("developer deployment-freeze sign"));
        assert!(instructions.contains("legacy, ml-dsa-65 or p521"));
        let legacy = payload_instructions(vote.into(), SubmissionForm::Execution);
        assert!(legacy.contains("--scheme legacy"));
        assert!(!legacy.contains("ml-dsa-65") && !legacy.contains("p521"));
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
        assert_eq!(lines, vec![(address.into(), AccountSignature::Old(signature))]);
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
        let result = tally(
            committee.clone(),
            vote,
            SubmissionForm::Execution,
            entries.into_iter().map(|(a, s)| (a.into(), AccountSignature::Old(s))).collect(),
        )
        .unwrap();
        assert_eq!(result.signed_stake(), 90 * unit);
        assert_eq!(result.problems.len(), 3, "{:?}", result.problems);
        assert!(!result.reaches_quorum());
        assert!(result.report().contains("below the quorum threshold"));

        // Members 1, 2, 3 and 4 hold 140: the threshold is reached, and the inputs set their slots.
        let entries: Vec<_> = (1..5).map(|index| sign(index, rng)).collect();
        let result = tally(
            committee,
            vote,
            SubmissionForm::Execution,
            entries.into_iter().map(|(a, s)| (a.into(), AccountSignature::Old(s))).collect(),
        )
        .unwrap();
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

    /// Before the version of the vote, `tally`, `status` and `payload` report a submission in an execution.
    /// `tally` reports as [`tally`] does.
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
        let expected = tally(
            committee.clone(),
            vote,
            SubmissionForm::Execution,
            entries.clone().into_iter().map(|(a, s)| (a.into(), AccountSignature::Old(s))).collect(),
        )
        .unwrap();
        assert_eq!(output, expected.report());
        let (summary, details) = output.rsplit_once('\n').unwrap();
        assert!(summary.ends_with("reaches the quorum threshold"), "{output}");
        let details: serde_json::Value = serde_json::from_str(details).unwrap();
        assert_eq!(details["quorum"], true);
        assert_eq!(details["signers"], 3);
        assert_eq!(details["stake"], committee.total_stake());

        let output = run(&["status", "--endpoint", &stub()]).unwrap();
        assert_eq!(
            output.lines().last(),
            Some(format!("At the next block, `submit` sends them in {execution}.").as_str())
        );
        // The payload expires 100 blocks after the tip of its node. That tip is 100 blocks before `height`, or
        // the genesis block under a schedule in which the version of the vote starts sooner.
        let tip = height.saturating_sub(100);
        let (url, _) = stub_node(node_routes(tip, vote.nonce, &committee));
        let output = run(&["payload", "--action", "thaw", "--expires-in", "100", "--endpoint", &url]).unwrap();
        let last = format!("At the next block, `submit` sends the signatures in {execution}.");
        assert_eq!(output.lines().last(), Some(last.as_str()), "{output}");
        let thaw = FreezeVote { action: ACTION_THAW, duration: 0, expires: tip + 100, ..vote };
        assert_eq!(output.lines().nth(1), Some(format!("  {}", thaw.literal()).as_str()), "{output}");
    }

    /// `submit` sends an execution of `submit_votes` from a tip that is at the freeze version and whose next
    /// block is before the version of the vote. It then takes `--record`, ignores `--transaction-expires-in`,
    /// and reads the signatures file next.
    ///
    /// A schedule in which the version of the vote starts one block after the freeze version has no such tip,
    /// and no block takes the execution. The heights of `dev-network` are one. From the last tip before the
    /// version of the vote, `submit` refuses before it reads the signatures file, and from the tip after it,
    /// it sends the built-in transaction.
    #[test]
    fn test_submit_before_the_vote_version() {
        let (_, _, committee) = sample_committee(3, &mut TestRng::default());
        let literal = FreezeVote { expires: first_builtin_height(), ..sample_vote() }.literal();
        let freeze_height = CurrentNetwork::CONSENSUS_HEIGHT(DEPLOYMENT_FREEZE_CONSENSUS_VERSION).unwrap();
        // The next block is the last one before the version of the vote.
        let height = first_builtin_height() - 2;
        let (url, requested) = stub_node(node_routes(height, 3, &committee));
        let args = ["submit", "--signatures", "no-such-file", "--payload", &literal, "--dev-key", "0", "--dry-run"];
        let options = ["--record", "{}", "--transaction-expires-in", "1", "--endpoint", &url];
        let error = run(&[&args[..], &options[..]].concat()).unwrap_err().to_string();
        match height >= freeze_height {
            true => assert!(error.contains("Failed to read no-such-file"), "{error}"),
            false => {
                assert!(error.contains("accepts submissions from the block after the freeze version"), "{error}");
                // The node is asked for its height only.
                let requested: Vec<_> = requested.try_iter().collect();
                assert!(requested.len() == 1 && requested[0].ends_with("block/height/latest"), "{requested:?}");
                // The next tip is the first one at the freeze version, and its next block takes the built-in.
                assert_eq!(height + 1, freeze_height);
                let form = SubmissionForm::of_freeze_votes::<CurrentNetwork>(freeze_height + 1);
                assert_eq!(form, SubmissionForm::Builtin);
            }
        }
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

    /// `submit` reads the height of the node once, so that the form of the submission, the tally and the expiry
    /// of the transaction are for the block after the same height. The node here is one block higher each time
    /// that it is asked for its height, and the payload is valid in the block after the first height only.
    /// `submit` passes every check of the votes, and stops when it asks for the genesis block, which the node
    /// here does not have.
    ///
    /// The test needs a block that takes the vote in a built-in transaction. No network schedules `V25`, so
    /// only the heights of `dev-network` have one.
    #[cfg(feature = "dev-network")]
    #[test]
    fn test_submit_reads_the_height_once() {
        use super::super::protocol_vote::tests::{body_of, stub_node_with};
        use std::sync::atomic::{AtomicU32, Ordering};
        // The heights of `dev-network` can be set to leave the version of the vote out.
        let Some(height) = first_builtin_height().checked_add(100) else { return };
        let rng = &mut TestRng::default();
        let (keys, addresses, committee) = sample_committee(3, rng);
        let vote = FreezeVote { expires: height + 2, ..sample_vote() };
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for (key, address) in keys.iter().zip(&addresses) {
            writeln!(file, "{address} {}", key.sign(&fields, rng).unwrap()).unwrap();
        }
        let routes = node_routes(height, vote.nonce, &committee);
        let latest = AtomicU32::new(height);
        let (url, requested) = stub_node_with(move |path| match path.ends_with("block/height/latest") {
            true => Some(latest.fetch_add(1, Ordering::SeqCst).to_string()),
            false => body_of(&routes, path),
        });

        let literal = vote.literal();
        let signatures = file.path().to_str().unwrap();
        let args = ["submit", "--payload", &literal, "--signatures", signatures, "--dev-key", "0", "--dry-run"];
        let error = run(&[&args[..], &["--transaction-expires-in", "2", "--endpoint", &url]].concat()).unwrap_err();
        assert!(format!("{error:#}").contains("The node did not return the genesis block"), "{error:#}");
        let reads = requested.try_iter().filter(|path| path.ends_with("block/height/latest")).count();
        assert_eq!(reads, 1);
    }

    /// The options of the built-in transaction are the key, fee and broadcast options of `submit`, with the
    /// expiry of the transaction.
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
        // Every member signs. A duplicate, a signature by the wrong key, and a non-member do not count.
        let entries = vec![
            sign(1, rng),
            sign(3, rng),
            sign(1, rng),
            (addresses[4], keys[0].sign(&fields, rng).unwrap()),
            sign(2, rng),
            (Address::try_from(&outsider).unwrap(), outsider.sign(&fields, rng).unwrap()),
            sign(0, rng),
            sign(4, rng),
        ];
        let result = tally(
            committee,
            vote,
            SubmissionForm::Builtin,
            entries.into_iter().map(|(a, s)| (a.into(), AccountSignature::Old(s))).collect(),
        )
        .unwrap();
        assert_eq!(result.signed_stake(), 150 * UNIT);
        let payer = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let transaction = sample_submission(&result, &payer, rng);
        // The submission survives its byte and JSON forms.
        let wire = transaction.to_bytes_le().unwrap();
        assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).unwrap(), transaction);
        assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&transaction.to_string()).unwrap(), transaction);
        let signed = transaction.builtin().unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.body.header.signer, Address::try_from(&payer).unwrap().into());
        assert_eq!(signed.body.header.base_fee, signed.body.minimum_base_fee().unwrap());
        assert_eq!(signed.body.action.function_name(), "protocol_vote");
        let BuiltinAction::ProtocolVote(protocol_vote) = &signed.body.action;
        assert_eq!(protocol_vote.vote, ProtocolVoteMessage::DeploymentFreeze(vote));
        assert_eq!(protocol_vote.vote.control_key(), 0);
        // It lists the signers only, each once, by stake.
        let listed: Vec<_> = protocol_vote.entries.iter().map(|(address, _)| address.legacy().unwrap()).collect();
        assert_eq!(listed, vec![addresses[4], addresses[3], addresses[2], addresses[1], addresses[0]]);
        let carried_fields = protocol_vote.vote.to_fields::<CurrentNetwork>().unwrap();
        assert_eq!(carried_fields, fields);
        assert!(protocol_vote.verify_signatures().unwrap());
        // A signature does not verify over another vote.
        let thaw = FreezeVote { action: ACTION_THAW, duration: 0, ..vote };
        let (Identity::Old(address), AccountSignature::Old(signature)) = &protocol_vote.entries[0] else {
            panic!("expected a legacy vote")
        };
        assert!(!signature.verify(address, &thaw.to_fields::<CurrentNetwork>().unwrap()));
    }
}
