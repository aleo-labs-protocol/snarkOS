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
    deployment_freeze::{
        DEFAULT_EXPIRES_IN,
        EndpointArgs,
        MIN_EXPIRES_IN,
        SignedStake,
        VoteArgs,
        activation,
        check_signatures,
        endpoint_uri,
        fetch_committee,
        fetch_height,
        fetch_nonce,
        get_mapping_value,
        parse_signature_lines,
        payload_instructions,
    },
    transfer_public::{MIN_TRANSACTION_EXPIRES_IN, SignedOptions},
};

use snarkvm::{
    ledger::{
        block::{BuiltinAction, PROOF_SWITCH_CONSENSUS_VERSION},
        committee::Committee,
    },
    prelude::{Address, Network, Signature},
    synthesizer::process::aleo_protocol_controls::{
        FREEZE_MAPPING,
        FreezeWindow,
        MAX_PROTOCOL_VOTE_ENTRIES,
        NONCE_MAPPING,
        PROTOCOL_CONTROLS_PROGRAM_ID,
        ProofSwitchVote,
        ProofSystem,
        ProtocolVote,
        control_key,
        is_proof_switch_enforced,
    },
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use ureq::http::Uri;

/// The name the submission is reported under.
const OPERATION: &str = "aleo_protocol_controls.aleo/protocol_vote";
/// The help of `--payload`. A payload holds the name of its proof system in single quotes, so a shell
/// takes it whole only inside double quotes.
const PAYLOAD_HELP: &str = "The payload the validators signed, as `payload` printed it. Put it inside double quotes, because it holds the name of the proof system in single quotes: \"{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 1u8, nonce: 0u64, expires: 25000000u32 }\"";
/// The help of `--transaction-expires-in`, which `submit` gives the `--expires-in` of the options it shares.
const TRANSACTION_EXPIRES_IN_HELP: &str = "The number of blocks, from the latest block, after which the submission can no longer be included. The submission never outlives the payload";

/// Prepares, tallies and submits signed votes on the switch of one proof system, or shows the switch of
/// every proof system. A disable that passes stops the acceptance of every proof of that system from
/// the next block, until an enable passes.
///
/// Validators do not send transactions. Each signs the payload printed by `payload` with
/// `snarkos account sign`; anyone collects the signatures, checks them with `tally`, and submits them
/// in one built-in transaction with `submit`, paying its fee. The submission carries no proof.
#[derive(Debug, Parser)]
pub struct ProofSwitch {
    #[clap(subcommand)]
    command: ProofSwitchCommand,
}

/// The action of a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Action {
    /// Stop the acceptance of the proofs of the system, until an enable vote passes.
    Disable,
    /// Restore the acceptance of the proofs of the system.
    Enable,
}

impl Action {
    const fn code(self) -> u8 {
        match self {
            Self::Disable => ProofSwitchVote::ACTION_DISABLE,
            Self::Enable => ProofSwitchVote::ACTION_ENABLE,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ProofSwitchCommand {
    /// Print the switch and the vote nonce of every proof system, and the committee's quorum threshold.
    Status {
        #[clap(flatten)]
        endpoint: EndpointArgs,
    },
    /// Print the payload validators sign for a vote on the current nonce of a proof system, and the
    /// command to sign it.
    Payload {
        /// The name of the proof system to vote on. `status` lists the names.
        #[clap(long, default_value = ProofSystem::Varuna.name(), value_parser = parse_proof_system)]
        system: ProofSystem,
        /// The action to vote on.
        #[clap(long, value_enum)]
        action: Action,
        /// The number of blocks, from the latest block, for which the signatures stay valid. At least 100.
        #[clap(long, default_value_t = DEFAULT_EXPIRES_IN)]
        expires_in: u32,
        #[clap(flatten)]
        endpoint: EndpointArgs,
    },
    /// Check collected signatures against the latest committee, and sum their stake. Sends nothing.
    #[command(mut_arg("payload", |arg| arg.help(PAYLOAD_HELP)))]
    Tally {
        #[clap(flatten)]
        votes: VoteArgs,
        #[clap(flatten)]
        endpoint: EndpointArgs,
    },
    /// Submit collected signatures that reach the quorum threshold, in one built-in transaction you pay for.
    #[command(
        mut_arg("payload", |arg| arg.help(PAYLOAD_HELP)),
        mut_arg("expires_in", |arg| arg.long("transaction-expires-in").value_name("TRANSACTION_EXPIRES_IN").help(TRANSACTION_EXPIRES_IN_HELP)),
        mut_arg("private_key", |arg| arg.help("The private key that signs the submission and pays its fee. It need not be a validator's")),
        mut_arg("private_key_file", |arg| arg.help("Specify the path to a file containing the private key that signs the submission and pays its fee")),
        mut_arg("dev_key", |arg| arg.help("Use a developer validator key to sign the submission")),
        mut_arg("wait", |arg| arg.help("Wait for the submission to be accepted by the network, and fail if it is rejected. Requires --broadcast"))
    )]
    Submit {
        #[clap(flatten)]
        votes: VoteArgs,
        #[clap(flatten)]
        options: Box<SignedOptions>,
    },
}

impl ProofSwitch {
    /// Runs the proof switch subcommand.
    pub fn parse<N: Network>(self) -> Result<String> {
        match self.command {
            ProofSwitchCommand::Status { endpoint } => status::<N>(&endpoint.endpoint),
            ProofSwitchCommand::Payload { system, action, expires_in, endpoint } => {
                payload::<N>(&endpoint.endpoint, system, action, expires_in)
            }
            ProofSwitchCommand::Tally { votes, endpoint } => {
                let (vote, entries) = read_votes::<N>(&votes)?;
                let endpoint = endpoint_uri::<N>(&endpoint.endpoint)?;
                let next_height = fetch_height::<N>(&endpoint)?.saturating_add(1);
                Ok(tally_from_node::<N>(&endpoint, vote, entries, next_height)?.report())
            }
            ProofSwitchCommand::Submit { votes, options } => submit::<N>(&votes, &options),
        }
    }
}

/// Returns the names of the proof systems, in the order of their control keys.
fn proof_system_names() -> String {
    ProofSystem::ALL.map(|system| system.name()).join(", ")
}

/// Parses the name of a proof system. An unknown name is refused with the names that exist.
fn parse_proof_system(name: &str) -> Result<ProofSystem> {
    ProofSystem::from_name(name)
        .map_err(|_| anyhow!("unknown proof system '{name}'; the proof systems are: {}", proof_system_names()))
}

/// Names the transactions that rest on a proof system: the ones a disable of the system refuses.
const fn transactions_of(system: ProofSystem) -> &'static str {
    match system {
        ProofSystem::Varuna => "deployments, executions and fee transactions",
    }
}

/// Parses a payload and checks it as the node will: the exact form, a known proof system, this
/// network, and a known action.
fn parse_vote<N: Network>(literal: &str) -> Result<ProofSwitchVote> {
    let vote = ProofSwitchVote::parse::<N>(literal).with_context(|| {
        format!(
            "The payload is not a vote on the switch of a proof system ({}). On a command line, put it inside double quotes: it holds the name of the proof system in single quotes",
            proof_system_names()
        )
    })?;
    ensure!(vote.network_id == N::ID, "The payload is for network {}, not {}", vote.network_id, N::ID);
    vote.validate()?;
    Ok(vote)
}

/// Describes a vote's action.
fn describe(vote: &ProofSwitchVote) -> String {
    let system = vote.system;
    match vote.disables() {
        true => format!(
            "disable the proof system `{system}` from the block after the vote passes, until an enable vote passes"
        ),
        false => format!("enable the proof system `{system}` from the block after the vote passes"),
    }
}

/// The result of checking collected signatures against a committee.
#[derive(Debug)]
struct Tally<N: Network> {
    vote: ProofSwitchVote,
    committee: Committee<N>,
    /// The valid signatures from committee members, with each member's stake.
    signed: SignedStake<N>,
    /// One line per signature that does not count, saying why.
    problems: Vec<String>,
}

impl<N: Network> Tally<N> {
    /// Returns the entries a submission carries: the valid signatures, largest stake first, and at
    /// most `MAX_PROTOCOL_VOTE_ENTRIES` of them. The node rejects a submission in which one entry is
    /// a duplicate, not a member, or does not verify, so the signatures that do not count are left out.
    fn entries(&self) -> Vec<(Address<N>, Signature<N>, u64)> {
        let mut entries: Vec<_> =
            self.signed.iter().map(|(address, (signature, stake))| (*address, *signature, *stake)).collect();
        // The sort is stable, so members with equal stake keep the order of the signatures file.
        entries.sort_by_key(|(_, _, stake)| std::cmp::Reverse(*stake));
        entries.truncate(MAX_PROTOCOL_VOTE_ENTRIES);
        entries
    }

    /// Returns the stake of the entries a submission carries, summed as the node sums it.
    fn signed_stake(&self) -> u64 {
        self.entries().iter().fold(0u64, |sum, (_, _, stake)| sum.saturating_add(*stake))
    }

    fn reaches_quorum(&self) -> bool {
        self.signed_stake() >= self.committee.quorum_threshold()
    }

    fn report(&self) -> String {
        let mut lines = vec![format!(
            "Vote: {} (nonce {}, valid before block {})",
            describe(&self.vote),
            self.vote.nonce,
            self.vote.expires
        )];
        for (address, (_, stake)) in &self.signed {
            lines.push(format!("  signed: {address} ({stake} microcredits)"));
        }
        for problem in &self.problems {
            lines.push(format!("  ignored: {problem}"));
        }
        if self.signed.len() > MAX_PROTOCOL_VOTE_ENTRIES {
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
    fn ensure_quorum(&self) -> Result<()> {
        ensure!(
            self.reaches_quorum(),
            "{}\nThe signatures do not reach the quorum threshold; nothing was submitted",
            self.report()
        );
        Ok(())
    }

    /// Returns the built-in action that submits the counted signatures.
    fn action(&self) -> Result<BuiltinAction<N>> {
        let entries = self.entries().into_iter().map(|(address, signature, _)| (address, signature)).collect();
        Ok(BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new(self.vote, entries)?)))
    }
}

/// Checks each signature over the vote against `committee`, as the node will: it must come from a
/// committee member and verify over the fields of the vote message; a member counts once, with the
/// stake the committee gives it.
fn tally<N: Network>(
    committee: Committee<N>,
    vote: ProofSwitchVote,
    entries: Vec<(Address<N>, Signature<N>)>,
) -> Result<Tally<N>> {
    // The fields `snarkos account sign --message` signs for the payload.
    let fields = vote.to_fields::<N>()?;
    let (signed, problems) = check_signatures(&committee, &fields, entries);
    Ok(Tally { vote, committee, signed, problems })
}

/// Checks the vote against the state of its proof system's switch that a node reported, as the node
/// will for the block at `next_height`: the vote is for the current nonce, has not expired, and changes
/// the state.
fn ensure_vote_is_current(vote: &ProofSwitchVote, nonce: u64, window: FreezeWindow, next_height: u32) -> Result<()> {
    ensure!(vote.nonce == nonce, "The payload is for nonce {}, but the current nonce is {nonce}", vote.nonce);
    ensure!(
        next_height < vote.expires,
        "The payload expired: it is valid before block {}, and the next block is {next_height}",
        vote.expires
    );
    // A disable is a change while no disable is in force or pending; an enable while one is.
    let disabled = window.is_policy_active_at(next_height);
    let system = vote.system;
    match (vote.disables(), disabled) {
        (true, true) => {
            bail!("The proof system `{system}` is already disabled: a vote to disable it would be rejected")
        }
        (false, false) => bail!("The proof system `{system}` is not disabled: a vote to enable it would be rejected"),
        _ => Ok(()),
    }
}

/// Parses the payload of the collected votes, then reads their signatures file.
#[allow(clippy::type_complexity)]
fn read_votes<N: Network>(votes: &VoteArgs) -> Result<(ProofSwitchVote, Vec<(Address<N>, Signature<N>)>)> {
    let vote = parse_vote::<N>(&votes.payload)?;
    let text =
        std::fs::read_to_string(&votes.signatures).with_context(|| format!("Failed to read {}", votes.signatures))?;
    Ok((vote, parse_signature_lines::<N>(&text)?))
}

/// Checks the vote against the node's nonce and switch of the vote's proof system for the block at
/// `next_height`, and tallies the signatures against the latest committee. The node is not asked for its
/// height: the caller reads it once, so that every check of one command rests on the same block.
fn tally_from_node<N: Network>(
    endpoint: &Uri,
    vote: ProofSwitchVote,
    entries: Vec<(Address<N>, Signature<N>)>,
    next_height: u32,
) -> Result<Tally<N>> {
    let (nonce, window) =
        (fetch_nonce::<N>(endpoint, &mapping_key::<N>(vote.system))?, fetch_switch::<N>(endpoint, vote.system)?);
    ensure_vote_is_current(&vote, nonce, window, next_height)?;
    tally(fetch_committee::<N>(endpoint)?, vote, entries)
}

/// Prints the payload for a vote on the current nonce of the given proof system.
fn payload<N: Network>(endpoint: &str, system: ProofSystem, action: Action, expires_in: u32) -> Result<String> {
    // Check the expiry before querying the node.
    ensure!(
        expires_in >= MIN_EXPIRES_IN,
        "--expires-in must be at least {MIN_EXPIRES_IN} blocks, to leave time to collect and submit the signatures"
    );
    let endpoint = endpoint_uri::<N>(endpoint)?;
    let nonce = fetch_nonce::<N>(&endpoint, &mapping_key::<N>(system))?;
    let height = fetch_height::<N>(&endpoint)?;
    let expires = height.checked_add(expires_in).ok_or_else(|| anyhow!("--expires-in is too large"))?;
    let vote = ProofSwitchVote { network_id: N::ID, system, action: action.code(), nonce, expires };
    Ok(payload_instructions(&vote.literal(), N::ID))
}

/// Tallies the signatures, refuses to send them short of the quorum threshold or before the switch
/// version, and sends them in one `protocol_vote` built-in transaction. The height of the node is read
/// once: the version check, the tally and the expiry of the transaction are for the block after it.
fn submit<N: Network>(votes: &VoteArgs, options: &SignedOptions) -> Result<String> {
    ensure!(
        options.expires_in >= MIN_TRANSACTION_EXPIRES_IN,
        "--transaction-expires-in must be at least {MIN_TRANSACTION_EXPIRES_IN} blocks"
    );
    let endpoint = endpoint_uri::<N>(&options.endpoint)?;
    let height = fetch_height::<N>(&endpoint)?;
    ensure_votes_accepted::<N>(height)?;
    let (vote, entries) = read_votes::<N>(votes)?;
    let tally = tally_from_node::<N>(&endpoint, vote, entries, height.saturating_add(1))?;
    tally.ensure_quorum()?;
    let report = tally.report();

    let private_key = options.private_key::<N>()?;
    let expires_at = submission_expiry(height, options.expires_in, tally.vote.expires)?;
    // With `--wait`, this fails if the vote was rejected and only its fee was paid (for example, when
    // another vote changed the nonce first).
    let result = options.sign_and_send(&endpoint, &private_key, tally.action()?, expires_at, OPERATION.to_string())?;
    Ok(format!("{report}\n{result}"))
}

/// Returns the height before which a block must include a submission: `expires_in` blocks after the latest
/// block, at `height`, and the expiry of the payload at the latest, since the node rejects the vote from that
/// block. Fails unless the block after the latest one can include the submission.
fn submission_expiry(height: u32, expires_in: u32, payload_expires: u32) -> Result<u32> {
    let expires_at = height
        .checked_add(expires_in)
        .ok_or_else(|| anyhow!("--transaction-expires-in is too large"))?
        .min(payload_expires);
    let next_height = height.saturating_add(1);
    ensure!(
        next_height < expires_at,
        "The submission would be valid before block {expires_at}, and the next block is {next_height}; nothing was submitted"
    );
    Ok(expires_at)
}

/// Returns `k`, the key of the proof system in the mappings of `aleo_protocol_controls.aleo`: its control key.
fn mapping_key<N: Network>(system: ProofSystem) -> String {
    control_key::<N>(system.control_key()).to_string()
}

/// Reads `aleo_protocol_controls.aleo/freeze[k]`, where `k` is the control key of the proof system.
/// Before the first vote on the switch of that system, it is the default window, which disables nothing.
fn fetch_switch<N: Network>(endpoint: &Uri, system: ProofSystem) -> Result<FreezeWindow> {
    match get_mapping_value::<N>(endpoint, FREEZE_MAPPING, &mapping_key::<N>(system))? {
        Some(value) => FreezeWindow::from_value(&value),
        None => Ok(FreezeWindow::default()),
    }
}

/// Fails unless the block after the latest one, at `height`, accepts a vote submission.
fn ensure_votes_accepted<N: Network>(height: u32) -> Result<()> {
    let next_height = height.saturating_add(1);
    ensure!(
        is_proof_switch_enforced::<N>(next_height),
        "The network accepts votes on the proof switch from {}; the next block is {next_height}",
        activation::<N>(PROOF_SWITCH_CONSENSUS_VERSION)
    );
    Ok(())
}

/// Prints the switch and the nonce of every proof system, and the committee's quorum threshold.
fn status<N: Network>(endpoint: &str) -> Result<String> {
    let endpoint = endpoint_uri::<N>(endpoint)?;
    let height = fetch_height::<N>(&endpoint)?;
    let mut systems = Vec::with_capacity(ProofSystem::ALL.len());
    for system in ProofSystem::ALL {
        systems.push((
            system,
            fetch_switch::<N>(&endpoint, system)?,
            fetch_nonce::<N>(&endpoint, &mapping_key::<N>(system))?,
        ));
    }
    let committee = fetch_committee::<N>(&endpoint)?;
    Ok(status_report::<N>(height, &systems, &committee))
}

/// Formats the status for the given node state: the switch window and the nonce of each proof system.
fn status_report<N: Network>(
    height: u32,
    systems: &[(ProofSystem, FreezeWindow, u64)],
    committee: &Committee<N>,
) -> String {
    let mut lines = vec![format!("Latest height: {height}")];
    let next_height = height.saturating_add(1);
    if !is_proof_switch_enforced::<N>(next_height) {
        lines.push(format!(
            "The proof switch is not active yet: votes can be submitted from {}",
            activation::<N>(PROOF_SWITCH_CONSENSUS_VERSION)
        ));
    }
    for (system, window, nonce) in systems {
        let key = system.control_key();
        lines.push(format!("Proof system `{system}`:"));
        lines.push(format!(
            "  {PROTOCOL_CONTROLS_PROGRAM_ID}/{FREEZE_MAPPING}[{key}u8]: {{ start: {}u32, end: {}u32 }}",
            window.start, window.end
        ));
        lines.push(match window {
            window if window.is_frozen_at(next_height) => format!(
                "  Disabled since block {}, until an enable vote passes: {} are refused",
                window.start,
                transactions_of(*system)
            ),
            window if window.is_policy_active_at(next_height) => {
                format!("  A disable has passed: `{system}` is disabled from block {}", window.start)
            }
            _ => "  Enabled".to_string(),
        });
        lines.push(format!("  Vote nonce ({NONCE_MAPPING}[{key}u8]): {nonce}"));
    }
    lines.push(format!(
        "Committee: {} members, stake {}; a vote needs signatures holding {}",
        committee.members().len(),
        committee.total_stake(),
        committee.quorum_threshold()
    ));
    for (address, (stake, _, _)) in committee.members() {
        lines.push(format!("  {address} ({stake} microcredits)"));
    }
    lines.push("Votes are signed off chain; check collected signatures with `tally`.".to_string());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{super::transfer_public::build_transaction, *};
    use crate::helpers::dev::get_development_key;
    use indexmap::IndexMap;
    use snarkvm::{
        ledger::block::Transaction,
        prelude::{Field, FromBytes, MainnetV0, PrivateKey, TestRng, ToBytes, Value},
    };

    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        str::FromStr,
        sync::mpsc::{Receiver, channel},
    };

    type CurrentNetwork = MainnetV0;

    /// The stake unit of the sample committees.
    const UNIT: u64 = 1_000_000_000_000;
    /// The vote message of ARC-53: a disable of `varuna` on mainnet, at nonce 0.
    const ARC_LITERAL: &str = "{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 1u8, nonce: 0u64, expires: 25000000u32 }";

    /// The route of the latest height of a node.
    const HEIGHT_ROUTE: &str = "block/height/latest";

    /// Returns the first height of the version of the proof switch.
    fn first_switch_height() -> u32 {
        CurrentNetwork::CONSENSUS_HEIGHT(PROOF_SWITCH_CONSENSUS_VERSION).unwrap()
    }

    fn sample_vote() -> ProofSwitchVote {
        ProofSwitchVote {
            network_id: CurrentNetwork::ID,
            system: ProofSystem::Varuna,
            action: ProofSwitchVote::ACTION_DISABLE,
            nonce: 3,
            expires: 1_000_000,
        }
    }

    /// Starts a node stub that answers GET requests as the REST API of a node does. A request whose path
    /// ends with a route gets the JSON body of that route; another path gets 404. Returns the base URL
    /// of the stub, and the paths that it is asked for.
    fn stub_node(routes: Vec<(String, String)>) -> (String, Receiver<String>) {
        stub_node_with(move |path| body_of(&routes, path))
    }

    /// Returns the JSON body of the route that the path of a request ends with, if there is one.
    fn body_of(routes: &[(String, String)], path: &str) -> Option<String> {
        routes.iter().find(|(route, _)| path.ends_with(route.as_str())).map(|(_, body)| body.clone())
    }

    /// Starts a node stub that answers a GET request with the JSON body that `respond` gives for its path,
    /// or with 404 if it gives none. Returns the base URL of the stub, and the paths that it is asked for.
    fn stub_node_with(respond: impl Fn(&str) -> Option<String> + Send + 'static) -> (String, Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (sender, requested) = channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Ok(read_half) = stream.try_clone() else { continue };
                let mut lines = BufReader::new(read_half).lines().map_while(Result::ok);
                let request_line = lines.next().unwrap_or_default();
                // Read the headers, up to the empty line that ends them.
                lines.by_ref().take_while(|line| !line.is_empty()).for_each(drop);
                let path = request_line.split_whitespace().nth(1).unwrap_or_default().to_string();
                let response = match respond(&path) {
                    Some(body) => format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    None => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string(),
                };
                let _ = sender.send(path);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (url, requested)
    }

    /// Returns the routes of a node at the given height, with the given switch window and nonce of
    /// `system`, and the given committee. A window of `None` is a switch that no vote has written.
    fn node_routes(
        height: u32,
        system: ProofSystem,
        window: Option<FreezeWindow>,
        nonce: Option<u64>,
        committee: &Committee<CurrentNetwork>,
    ) -> Vec<(String, String)> {
        let key = system.control_key();
        let window = window.map(|window| window.to_value::<CurrentNetwork>().unwrap());
        let nonce = nonce.map(|nonce| Value::<CurrentNetwork>::from_str(&format!("{nonce}u64")).unwrap());
        vec![
            (HEIGHT_ROUTE.to_string(), height.to_string()),
            (format!("mapping/{FREEZE_MAPPING}/{key}u8"), serde_json::to_string(&window).unwrap()),
            (format!("mapping/{NONCE_MAPPING}/{key}u8"), serde_json::to_string(&nonce).unwrap()),
            ("committee/latest".to_string(), serde_json::to_string(committee).unwrap()),
        ]
    }

    /// Runs `snarkos developer proof-switch` with the given arguments, as the command line does.
    fn run(args: &[&str]) -> Result<String> {
        use crate::commands::CLI;
        CLI::try_parse_from([&["snarkos", "developer", "proof-switch"], args].concat())?.command.parse()
    }

    /// Samples keys, and a committee in which member `i` holds `(i + 1) * 10` units of stake.
    fn sample_committee(
        num_members: usize,
        rng: &mut TestRng,
    ) -> (Vec<PrivateKey<CurrentNetwork>>, Vec<Address<CurrentNetwork>>, Committee<CurrentNetwork>) {
        let keys: Vec<_> = (0..num_members).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
        let addresses: Vec<_> = keys.iter().map(|key| Address::try_from(key).unwrap()).collect();
        let members: IndexMap<_, _> = addresses
            .iter()
            .enumerate()
            .map(|(index, address)| (*address, ((index as u64 + 1) * 10 * UNIT, true, 0u8)))
            .collect();
        let committee = Committee::<CurrentNetwork>::new(1, members).unwrap();
        (keys, addresses, committee)
    }

    /// Builds the submission of a tally with fixed chain inputs.
    fn sample_submission(
        tally: &Tally<CurrentNetwork>,
        payer: &PrivateKey<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let genesis = Field::<CurrentNetwork>::from_u64(1).into();
        let state_root = Field::<CurrentNetwork>::from_u64(2).into();
        build_transaction::<CurrentNetwork, _>(
            payer,
            tally.action().unwrap(),
            0,
            genesis,
            state_root,
            420,
            [9; 32],
            rng,
        )
        .unwrap()
    }

    #[test]
    fn test_parse_vote() {
        let vote = sample_vote();
        let literal = vote.literal();
        assert_eq!(parse_vote::<CurrentNetwork>(&literal).unwrap(), vote);
        // The literal holds single quotes, so the sign command puts it inside double quotes.
        let instructions = payload_instructions(&literal, CurrentNetwork::ID);
        assert!(instructions.contains(&format!("--message \"{literal}\"")), "{instructions}");
        assert_eq!(parse_vote::<CurrentNetwork>(ARC_LITERAL).unwrap(), ProofSwitchVote {
            nonce: 0,
            expires: 25_000_000,
            ..vote
        });
        // Another network, or an action the node refuses, is refused.
        let testnet = ProofSwitchVote { network_id: 1, ..vote }.literal();
        assert!(parse_vote::<CurrentNetwork>(&testnet).is_err());
        let reserved = ProofSwitchVote { action: 3, ..vote }.literal();
        assert!(parse_vote::<CurrentNetwork>(&reserved).is_err());
        let enable = ProofSwitchVote { action: Action::Enable.code(), ..vote };
        assert!(describe(&parse_vote::<CurrentNetwork>(&enable.literal()).unwrap()).starts_with("enable"));
        assert!(describe(&vote).starts_with("disable"));
        // A deployment freeze payload is not a proof switch payload.
        let freeze = "{ aleo_protocol_controls: true, network_id: 0u16, action: 1u8, duration: 28800u32, nonce: 3u64, expires: 1000000u32 }";
        assert!(parse_vote::<CurrentNetwork>(freeze).is_err());
    }

    /// `tally` refuses a payload whose `system` is not the name of a proof system as an identifier
    /// literal. It refuses before it reads the signatures file or queries the node: neither exists here.
    #[test]
    fn test_tally_refuses_a_payload_without_a_known_system() {
        let tally = |payload: &str| {
            run(&["tally", "--payload", payload, "--signatures", "no-such-file", "--endpoint", "http://127.0.0.1:1"])
                .map_err(|error| format!("{error:#}"))
        };
        // The payload of ARC-53 passes the payload checks: the first failure is the signatures file.
        let error = tally(ARC_LITERAL).unwrap_err();
        assert!(error.contains("Failed to read no-such-file"), "{error}");

        let with_system = |system: &str| ARC_LITERAL.replace("'varuna'", system);
        // An unknown name.
        let error = tally(&with_system("'groth16'")).unwrap_err();
        assert!(error.contains("Unknown proof system 'groth16'"), "{error}");
        assert!(error.contains("(varuna)") && error.contains("double quotes"), "{error}");
        // A known name that is not an identifier literal: a string, the control key, and a boolean.
        for system in ["\"varuna\"", "1u8", "true"] {
            let error = tally(&with_system(system)).unwrap_err();
            assert!(error.contains("'system' must be an identifier literal"), "{system}: {error}");
        }
        // The name without its quotes, as a shell leaves it when the payload is inside single quotes.
        let error = tally(&with_system("varuna")).unwrap_err();
        assert!(error.contains("not an Aleo value") && error.contains("double quotes"), "{error}");
        // No `system` member, and a `system` member in another place.
        let error = tally(&ARC_LITERAL.replace(" system: 'varuna',", "")).unwrap_err();
        assert!(error.contains("members must be exactly"), "{error}");
        let moved = "{ aleo_proof_switch: true, system: 'varuna', network_id: 0u16, action: 1u8, nonce: 0u64, expires: 25000000u32 }";
        assert!(tally(moved).unwrap_err().contains("members must be exactly"));
    }

    /// `payload` prints the vote message for the node's network, the nonce of the named system and the
    /// node's height, and the sign command with the message inside double quotes.
    #[test]
    fn test_payload_prints_the_vote_message_for_the_node_state() {
        let rng = &mut TestRng::default();
        let (_, _, committee) = sample_committee(3, rng);
        // No vote has passed on `varuna`: the node holds no nonce, and the payload is for nonce 0.
        let (url, requested) = stub_node(node_routes(24_971_200, ProofSystem::Varuna, None, None, &committee));
        let output = run(&["payload", "--system", "varuna", "--action", "disable", "--endpoint", &url]).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!((lines[0], lines[1]), ("Payload:", format!("  {ARC_LITERAL}").as_str()), "{output}");
        let sign = format!(
            "  snarkos account sign --network 0 --private-key-file <validator key file> --message \"{ARC_LITERAL}\""
        );
        assert!(lines.contains(&sign.as_str()), "{output}");
        // The nonce is read under the control key of the system.
        let requested: Vec<_> = requested.try_iter().collect();
        assert!(
            requested
                .iter()
                .any(|path| path.ends_with("/mainnet/program/aleo_protocol_controls.aleo/mapping/nonce/1u8")),
            "{requested:?}"
        );

        // `varuna` is the default system. Two votes have passed on it: the payload is for nonce 2.
        let disabled = FreezeWindow { start: 500, end: u32::MAX };
        let (url, _) = stub_node(node_routes(700, ProofSystem::Varuna, Some(disabled), Some(2), &committee));
        let output = run(&["payload", "--action", "enable", "--expires-in", "100", "--endpoint", &url]).unwrap();
        let literal = "{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 2u8, nonce: 2u64, expires: 800u32 }";
        assert_eq!(output.lines().nth(1), Some(format!("  {literal}").as_str()), "{output}");
        assert_eq!(parse_vote::<CurrentNetwork>(literal).unwrap().system, ProofSystem::Varuna);
    }

    /// `payload` refuses a name that is not a proof system, and lists the names that are.
    #[test]
    fn test_payload_refuses_an_unknown_system() {
        let error = run(&["payload", "--system", "groth16", "--action", "disable"]).unwrap_err().to_string();
        assert!(error.contains("unknown proof system 'groth16'; the proof systems are: varuna"), "{error}");
        // The control key is not a name.
        assert!(run(&["payload", "--system", "1u8", "--action", "disable"]).is_err());
        assert_eq!(parse_proof_system("varuna").unwrap(), ProofSystem::Varuna);
        assert_eq!(proof_system_names(), "varuna");
    }

    /// The help of `tally` and of `submit` shows the payload inside double quotes.
    #[test]
    fn test_help_shows_the_payload_in_double_quotes() {
        use crate::commands::CLI;
        use clap::CommandFactory;
        let mut cli = CLI::command();
        let proof_switch = cli.find_subcommand_mut("developer").unwrap().find_subcommand_mut("proof-switch").unwrap();
        for name in ["tally", "submit"] {
            let help = proof_switch.find_subcommand_mut(name).unwrap().render_long_help().to_string();
            // The help is wrapped, so compare without whitespace.
            let squeezed: String = help.split_whitespace().collect();
            let expected: String = format!("\"{ARC_LITERAL}\"").split_whitespace().collect();
            assert!(squeezed.contains(&expected), "{help}");
        }
        let help = proof_switch.find_subcommand_mut("payload").unwrap().render_long_help().to_string();
        assert!(help.contains("--system <SYSTEM>") && help.contains("[default: varuna]"), "{help}");
    }

    /// The literal `payload` prints, signed by `snarkos account sign --message`, verifies in `tally`, and in
    /// the submission as the node verifies it: over the fields of the vote message that the built-in carries.
    #[test]
    fn test_account_sign_signature_verifies_in_tally_and_in_the_submission() {
        use crate::commands::CLI;
        let rng = &mut TestRng::default();
        let (keys, addresses, committee) = sample_committee(3, rng);
        let vote = sample_vote();
        let literal = vote.literal();
        let private_key_string = keys[0].to_string();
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
        let signature = cli.command.parse().unwrap();
        // The line a validator returns parses, and the payload parses back to the vote.
        let line = format!("{} {}\n", addresses[0], signature.trim());
        let mut entries = parse_signature_lines::<CurrentNetwork>(&line).unwrap();
        let vote = parse_vote::<CurrentNetwork>(&literal).unwrap();

        // The tally counts the signature, with the stake of its member.
        let result = tally(committee.clone(), vote, entries.clone()).unwrap();
        assert!(result.problems.is_empty(), "{:?}", result.problems);
        assert_eq!(result.signed_stake(), committee.get_stake(addresses[0]));
        assert!(!result.reaches_quorum());
        // With the other members, who sign the fields of the vote, it reaches the quorum threshold.
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        for index in [1, 2] {
            entries.push((addresses[index], keys[index].sign(&fields, rng).unwrap()));
        }
        let result = tally(committee.clone(), vote, entries.clone()).unwrap();
        assert!(result.problems.is_empty(), "{:?}", result.problems);
        result.ensure_quorum().unwrap();

        // `tally` gives the same result from a signatures file and the state of a node, whose nonce
        // of `varuna` is the nonce of the payload.
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for (address, signature) in &entries {
            writeln!(file, "{address} {signature}").unwrap();
        }
        let votes = VoteArgs { signatures: file.path().to_str().unwrap().to_string(), payload: literal.clone() };
        let (url, requested) = stub_node(node_routes(700, vote.system, None, Some(vote.nonce), &committee));
        let endpoint = endpoint_uri::<CurrentNetwork>(&url).unwrap();
        let (read_vote, read_entries) = read_votes::<CurrentNetwork>(&votes).unwrap();
        let from_node = tally_from_node::<CurrentNetwork>(&endpoint, read_vote, read_entries, 701).unwrap();
        assert_eq!((from_node.vote, from_node.signed_stake()), (vote, result.signed_stake()));
        assert_eq!(from_node.report(), result.report());
        assert!(from_node.report().contains("Vote: disable the proof system `varuna`"), "{}", from_node.report());
        let requested: Vec<_> = requested.try_iter().collect();
        for mapping in ["nonce", "freeze"] {
            assert!(requested.iter().any(|path| path.ends_with(&format!("/mapping/{mapping}/1u8"))), "{requested:?}");
        }
        // The tally is for the height that it is given: it does not ask the node for another.
        assert!(!requested.iter().any(|path| path.ends_with(HEIGHT_ROUTE)), "{requested:?}");
        // The same command refuses the payload once another vote on `varuna` has passed.
        let (url, _) = stub_node(node_routes(700, vote.system, None, Some(vote.nonce + 1), &committee));
        let error =
            run(&["tally", "--payload", &literal, "--signatures", &votes.signatures, "--endpoint", &url]).unwrap_err();
        assert!(error.to_string().contains("the current nonce is 4"), "{error}");

        // The submission carries the vote and the signature, and survives its byte and JSON forms.
        let payer = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let transaction = sample_submission(&result, &payer, rng);
        let wire = transaction.to_bytes_le().unwrap();
        assert_eq!(wire[..2], [1, 3]);
        assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).unwrap(), transaction);
        assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&transaction.to_string()).unwrap(), transaction);
        let signed = transaction.builtin().unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.body.header.signer, Address::try_from(&payer).unwrap());
        assert_eq!(signed.body.header.base_fee, signed.body.minimum_base_fee().unwrap());
        assert_eq!(signed.body.action.function_name(), "protocol_vote");
        let BuiltinAction::ProtocolVote(protocol_vote) = &signed.body.action;
        assert_eq!(protocol_vote.vote, vote);
        assert_eq!(protocol_vote.vote.system, ProofSystem::Varuna);
        // The entries are listed by stake, largest first.
        entries.reverse();
        assert_eq!(protocol_vote.entries, entries);
        // The node verifies each entry over the fields of the carried vote message.
        assert_eq!(fields, protocol_vote.vote.to_fields::<CurrentNetwork>().unwrap());
        assert_eq!(fields, crate::commands::aleo_literal_to_fields::<CurrentNetwork>(&literal).unwrap());
        assert!(protocol_vote.entries.iter().all(|(address, signature)| signature.verify(address, &fields)));
        // The signature does not verify over the other action.
        let enable = ProofSwitchVote { action: Action::Enable.code(), ..vote };
        assert!(!entries[0].1.verify(&entries[0].0, &enable.to_fields::<CurrentNetwork>().unwrap()));
    }

    #[test]
    fn test_tally() {
        let rng = &mut TestRng::default();
        // Five members with stakes 10, 20, 30, 40, 50 (scaled to the minimum stake): total 150, threshold 101.
        let (keys, addresses, committee) = sample_committee(5, rng);
        assert_eq!(committee.quorum_threshold(), 100 * UNIT + 1);
        let vote = sample_vote();
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let sign = |index: usize, rng: &mut TestRng| (addresses[index], keys[index].sign(&fields, rng).unwrap());

        // Members 1, 2 and 3 hold 90: below the threshold. A duplicate, a signature by the wrong key, a
        // signature over another payload and a non-member are reported and do not count.
        let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let outsider_address = Address::try_from(&outsider).unwrap();
        let other_fields = ProofSwitchVote { nonce: 4, ..vote }.to_fields::<CurrentNetwork>().unwrap();
        let entries = vec![
            sign(1, rng),
            sign(2, rng),
            sign(3, rng),
            sign(1, rng),
            (addresses[4], keys[0].sign(&fields, rng).unwrap()),
            (addresses[0], keys[0].sign(&other_fields, rng).unwrap()),
            (outsider_address, outsider.sign(&fields, rng).unwrap()),
        ];
        let result = tally(committee.clone(), vote, entries).unwrap();
        assert_eq!(result.signed_stake(), 90 * UNIT);
        assert_eq!(result.problems, vec![
            format!("{}: duplicate", addresses[1]),
            format!("{}: the signature does not match the payload", addresses[4]),
            format!("{}: the signature does not match the payload", addresses[0]),
            format!("{outsider_address}: not in the committee"),
        ]);
        assert!(!result.reaches_quorum());
        let report = result.report();
        assert!(report.contains("below the quorum threshold"), "{report}");
        assert!(report.contains(&format!(
            "Signed stake: {} of {} (threshold {})",
            90 * UNIT,
            150 * UNIT,
            100 * UNIT + 1
        )));
        // Submit refuses to send it, and says why.
        let error = result.ensure_quorum().unwrap_err().to_string();
        assert!(error.contains("nothing was submitted") && error.contains("ignored:"), "{error}");

        // Members 1, 2, 3 and 4 hold 140: the threshold is reached. The submission lists them once each,
        // largest stake first, without the signatures that do not count.
        let mut entries: Vec<_> = (1..5).map(|index| sign(index, rng)).collect();
        entries.push((outsider_address, outsider.sign(&fields, rng).unwrap()));
        entries.push(sign(2, rng));
        let result = tally(committee.clone(), vote, entries).unwrap();
        assert_eq!(result.signed_stake(), 140 * UNIT);
        assert!(result.reaches_quorum());
        result.ensure_quorum().unwrap();
        let BuiltinAction::ProtocolVote(protocol_vote) = result.action().unwrap();
        let listed: Vec<_> = protocol_vote.entries.iter().map(|(address, _)| *address).collect();
        assert_eq!(listed, vec![addresses[4], addresses[3], addresses[2], addresses[1]]);
        // The node's rule passes on the submitted list: members, once each, at the threshold, valid signatures.
        let stake: u64 = listed.iter().map(|address| committee.get_stake(*address)).sum();
        assert!(listed.iter().all(|address| committee.is_committee_member(*address)));
        assert!(stake >= committee.quorum_threshold());
        assert!(protocol_vote.entries.iter().all(|(address, signature)| signature.verify(address, &fields)));

        // One microcredit below the threshold is not enough: members 0, 3 and 4 hold 100 units.
        let entries = [0, 3, 4].map(|index| sign(index, rng)).to_vec();
        let result = tally(committee, vote, entries).unwrap();
        assert_eq!(result.signed_stake() + 1, result.committee.quorum_threshold());
        assert!(result.ensure_quorum().is_err());
    }

    /// The vote must be for the current nonce, must not expire by the next block, and must change the
    /// state, as the node requires.
    #[test]
    fn test_ensure_vote_is_current() {
        let disable = sample_vote();
        let enable = ProofSwitchVote { action: Action::Enable.code(), ..disable };
        let enabled = FreezeWindow { start: 0, end: 0 };
        let disabled = FreezeWindow { start: 500, end: u32::MAX };
        let check = |vote, nonce, window, next_height| {
            ensure_vote_is_current(vote, nonce, window, next_height).map_err(|error| error.to_string())
        };

        assert!(check(&disable, 3, enabled, 600).is_ok());
        assert!(check(&enable, 3, disabled, 600).is_ok());
        // A stale or a future nonce.
        assert!(check(&disable, 4, enabled, 600).unwrap_err().contains("nonce"));
        assert!(check(&disable, 2, enabled, 600).unwrap_err().contains("nonce"));
        // The last block that counts the vote is `expires - 1`.
        assert!(check(&disable, 3, enabled, disable.expires - 1).is_ok());
        assert!(check(&disable, 3, enabled, disable.expires).unwrap_err().contains("expired"));
        // A vote that does not change the state. A disable that has passed counts before its first block.
        assert!(check(&disable, 3, disabled, 600).unwrap_err().contains("already disabled"));
        assert!(check(&disable, 3, disabled, 499).unwrap_err().contains("already disabled"));
        assert!(check(&enable, 3, enabled, 600).unwrap_err().contains("not disabled"));
    }

    /// Submit refuses to send while the next block is before the switch version, `V25`, and then asks the node
    /// for its height only. It accepts from the tip before the first block of that version.
    #[test]
    fn test_submit_refuses_before_the_switch_version() {
        assert_eq!(PROOF_SWITCH_CONSENSUS_VERSION, snarkvm::prelude::ConsensusVersion::V25);
        // The next block is the last one before the switch version.
        let height = first_switch_height() - 2;
        let error = ensure_votes_accepted::<CurrentNetwork>(height).unwrap_err().to_string();
        assert!(error.contains("accepts votes on the proof switch from V25"), "{error}");
        assert!(ensure_votes_accepted::<CurrentNetwork>(0).is_err());
        // The next block is the first one of the switch version.
        ensure_votes_accepted::<CurrentNetwork>(height + 1).unwrap();

        let (_, _, committee) = sample_committee(3, &mut TestRng::default());
        let (url, requested) = stub_node(node_routes(height, ProofSystem::Varuna, None, Some(0), &committee));
        let args = ["submit", "--signatures", "votes.txt", "--payload", ARC_LITERAL, "--dev-key", "0", "--dry-run"];
        let error = run(&[&args[..], &["--endpoint", &url]].concat()).unwrap_err();
        assert!(format!("{error:#}").contains("accepts votes on the proof switch from V25"), "{error:#}");
        let requested: Vec<_> = requested.try_iter().collect();
        assert!(requested.len() == 1 && requested[0].ends_with(HEIGHT_ROUTE), "{requested:?}");
    }

    /// A submission is valid for `--transaction-expires-in` blocks after the latest block, and no longer than
    /// its payload. It is refused if the next block cannot include it.
    #[test]
    fn test_submission_expiry() {
        let expiry = |height, expires_in, payload_expires| {
            submission_expiry(height, expires_in, payload_expires).map_err(|error| error.to_string())
        };
        assert_eq!(expiry(100, MIN_TRANSACTION_EXPIRES_IN, 1_000_000), Ok(102));
        assert_eq!(expiry(100, 500, 1_000_000), Ok(600));
        // The payload expires first.
        assert_eq!(expiry(100, 500, 150), Ok(150));
        assert_eq!(expiry(100, 500, 102), Ok(102));
        // The next block, 101, is the first one that does not include the submission.
        assert!(expiry(100, 500, 101).unwrap_err().contains("the next block is 101"));
        assert!(expiry(100, 1, 1_000_000).unwrap_err().contains("valid before block 101"));
        assert!(expiry(u32::MAX - 1, 2, u32::MAX).unwrap_err().contains("--transaction-expires-in is too large"));
    }

    /// `submit` reads the height of the node once, so that the tally and the expiry of the transaction are for
    /// the block after the same height. The node here is one block higher each time that it is asked for its
    /// height, and the payload is valid in the block after the first height only. `submit` passes every check of
    /// the votes, and stops when it asks for the genesis block, which the node here does not have.
    ///
    /// The test needs a block that accepts the vote. No network schedules `V25`, so only the heights of
    /// `dev-network` have one.
    #[cfg(feature = "dev-network")]
    #[test]
    fn test_submit_reads_the_height_once() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // The heights of `dev-network` can be set to leave the switch version out.
        let Some(height) = first_switch_height().checked_add(100) else { return };
        let rng = &mut TestRng::default();
        let (keys, addresses, committee) = sample_committee(3, rng);
        let vote = ProofSwitchVote { nonce: 0, expires: height + 2, ..sample_vote() };
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for (key, address) in keys.iter().zip(&addresses) {
            writeln!(file, "{address} {}", key.sign(&fields, rng).unwrap()).unwrap();
        }
        let routes = node_routes(height, vote.system, None, Some(vote.nonce), &committee);
        let latest = AtomicU32::new(height);
        let (url, requested) = stub_node_with(move |path| match path.ends_with(HEIGHT_ROUTE) {
            true => Some(latest.fetch_add(1, Ordering::SeqCst).to_string()),
            false => body_of(&routes, path),
        });

        let literal = vote.literal();
        let signatures = file.path().to_str().unwrap();
        let args = ["submit", "--payload", &literal, "--signatures", signatures, "--dev-key", "0", "--dry-run"];
        let error = run(&[&args[..], &["--transaction-expires-in", "2", "--endpoint", &url]].concat()).unwrap_err();
        assert!(format!("{error:#}").contains("The node did not return the genesis block"), "{error:#}");
        let reads = requested.try_iter().filter(|path| path.ends_with(HEIGHT_ROUTE)).count();
        assert_eq!(reads, 1);
    }

    #[test]
    fn test_status_report() {
        let rng = &mut TestRng::default();
        let (_, addresses, committee) = sample_committee(3, rng);
        let disabled = [(ProofSystem::Varuna, FreezeWindow { start: 500, end: u32::MAX }, 1)];
        let report = status_report::<CurrentNetwork>(700, &disabled, &committee);
        assert!(report.contains("Proof system `varuna`:"), "{report}");
        assert!(
            report.contains("aleo_protocol_controls.aleo/freeze[1u8]: { start: 500u32, end: 4294967295u32 }"),
            "{report}"
        );
        assert!(
            report.contains(
                "Disabled since block 500, until an enable vote passes: deployments, executions and fee transactions are refused"
            ),
            "{report}"
        );
        assert!(report.contains("Vote nonce (nonce[1u8]): 1"), "{report}");
        assert!(report.contains(&format!("a vote needs signatures holding {}", committee.quorum_threshold())));
        assert!(addresses.iter().all(|address| report.contains(&address.to_string())), "{report}");
        // A disable that has passed, before its first block.
        let report = status_report::<CurrentNetwork>(498, &disabled, &committee);
        assert!(report.contains("A disable has passed: `varuna` is disabled from block 500"), "{report}");
        let enabled = [(ProofSystem::Varuna, FreezeWindow::default(), 2)];
        let report = status_report::<CurrentNetwork>(700, &enabled, &committee);
        assert!(report.contains("  Enabled\n  Vote nonce (nonce[1u8]): 2"), "{report}");
        // The report says that the switch is not active while the next block is before the switch version.
        let first = first_switch_height();
        let report = status_report::<CurrentNetwork>(first - 2, &enabled, &committee);
        assert!(report.contains("The proof switch is not active yet: votes can be submitted from V25"), "{report}");
        let report = status_report::<CurrentNetwork>(first - 1, &enabled, &committee);
        assert!(!report.contains("not active yet"), "{report}");
    }

    /// `status` reads the switch window and the nonce of every proof system from the node, under the
    /// control key of each system, and lists each system by name.
    #[test]
    fn test_status_lists_every_proof_system() {
        let rng = &mut TestRng::default();
        let (_, _, committee) = sample_committee(3, rng);
        let disabled = FreezeWindow { start: 500, end: u32::MAX };
        let (url, requested) = stub_node(node_routes(700, ProofSystem::Varuna, Some(disabled), Some(1), &committee));
        let report = run(&["status", "--endpoint", &url]).unwrap();
        assert!(report.starts_with("Latest height: 700\n"), "{report}");
        let listed: Vec<_> = report.lines().filter(|line| line.starts_with("Proof system ")).collect();
        let expected: Vec<_> = ProofSystem::ALL.iter().map(|system| format!("Proof system `{system}`:")).collect();
        assert_eq!(listed, expected, "{report}");
        assert_eq!(listed, ["Proof system `varuna`:"]);
        assert!(report.contains("freeze[1u8]: { start: 500u32, end: 4294967295u32 }"), "{report}");
        assert!(report.contains("Disabled since block 500"), "{report}");
        assert!(report.contains("Vote nonce (nonce[1u8]): 1"), "{report}");
        let requested: Vec<_> = requested.try_iter().collect();
        for system in ProofSystem::ALL {
            for mapping in [FREEZE_MAPPING, NONCE_MAPPING] {
                let route = format!("/mapping/{mapping}/{}u8", system.control_key());
                assert!(requested.iter().any(|path| path.ends_with(&route)), "{route}: {requested:?}");
            }
        }

        // A node on which no vote has passed holds neither value: `varuna` is enabled, at nonce 0.
        let (url, _) = stub_node(node_routes(700, ProofSystem::Varuna, None, None, &committee));
        let report = run(&["status", "--endpoint", &url]).unwrap();
        assert!(
            report.contains("freeze[1u8]: { start: 0u32, end: 0u32 }\n  Enabled\n  Vote nonce (nonce[1u8]): 0"),
            "{report}"
        );
    }

    #[test]
    fn test_parse_commands() {
        use crate::commands::{CLI, Command, DeveloperCommand};
        let parse = |args: &[&str]| CLI::try_parse_from([&["snarkos", "developer", "proof-switch"], args].concat());
        let command = |args: &[&str]| {
            let Command::Developer(developer) = parse(args).unwrap().command else {
                panic!("expected a developer command")
            };
            let DeveloperCommand::ProofSwitch(proof_switch) = developer.command else {
                panic!("expected proof-switch")
            };
            proof_switch.command
        };
        let ProofSwitchCommand::Payload { system, action, expires_in, .. } =
            command(&["payload", "--action", "disable", "--endpoint", "http://localhost:3030"])
        else {
            panic!("expected payload")
        };
        assert_eq!((system, action, expires_in), (ProofSystem::Varuna, Action::Disable, 28_800));
        assert!(parse(&["payload", "--system", "varuna", "--action", "disable"]).is_ok());
        assert!(parse(&["payload", "--system", "groth16", "--action", "disable"]).is_err());
        assert!(parse(&["payload", "--action", "enable", "--expires-in", "200"]).is_ok());
        assert!(parse(&["payload", "--action", "freeze"]).is_err());
        assert!(parse(&["payload"]).is_err());
        assert!(parse(&["tally", "--signatures", "votes.txt", "--payload", "{}"]).is_ok());
        // Submit needs a key and a mode.
        assert!(parse(&["submit", "--signatures", "votes.txt", "--payload", "{}", "--dry-run"]).is_err());
        assert!(
            parse(&["submit", "--signatures", "votes.txt", "--payload", "{}", "--private-key-file", "key"]).is_err()
        );
        let ProofSwitchCommand::Submit { options, .. } = command(&[
            "submit",
            "--signatures",
            "votes.txt",
            "--payload",
            "{}",
            "--private-key-file",
            "key",
            "--endpoint",
            "http://localhost:3030",
            "--broadcast",
            "--wait",
        ]) else {
            panic!("expected submit")
        };
        assert_eq!(options.private_key_file.as_deref(), Some("key"));
        assert!(options.wait);
        assert_eq!(options.expires_in, 300);
        // The expiry of the submission is `--transaction-expires-in`, not `--expires-in`.
        let submit =
            ["submit", "--signatures", "votes.txt", "--payload", "{}", "--private-key-file", "key", "--dry-run"];
        let ProofSwitchCommand::Submit { options, .. } =
            command(&[&submit[..], &["--transaction-expires-in", "7"]].concat())
        else {
            panic!("expected submit")
        };
        assert_eq!(options.expires_in, 7);
        assert!(parse(&[&submit[..], &["--expires-in", "7"]].concat()).is_err());
        assert!(parse(&["status"]).is_ok());
    }

    /// A payload that expires too soon is refused before the node is queried.
    #[test]
    fn test_payload_refuses_a_short_expiry() {
        let error =
            payload::<CurrentNetwork>("http://127.0.0.1:1", ProofSystem::Varuna, Action::Disable, MIN_EXPIRES_IN - 1)
                .unwrap_err();
        assert!(error.to_string().contains("--expires-in"), "{error}");
    }

    /// The key that signs the submission comes from `--dev-key` or from the key options.
    #[test]
    fn test_submit_options_private_key() {
        use crate::commands::{CLI, Command, DeveloperCommand};
        let key = PrivateKey::<CurrentNetwork>::new(&mut TestRng::default()).unwrap();
        let key_string = key.to_string();
        let options = |key_args: &[&str]| {
            let args = [
                &["snarkos", "developer", "proof-switch", "submit", "--signatures", "v", "--payload", "{}"],
                key_args,
                &["--dry-run"],
            ]
            .concat();
            let Command::Developer(developer) = CLI::try_parse_from(args).unwrap().command else { panic!() };
            let DeveloperCommand::ProofSwitch(proof_switch) = developer.command else { panic!() };
            let ProofSwitchCommand::Submit { options, .. } = proof_switch.command else { panic!() };
            options
        };
        assert_eq!(options(&["--private-key", key_string.as_str()]).private_key::<CurrentNetwork>().unwrap(), key);
        assert_eq!(
            options(&["--dev-key", "0"]).private_key::<CurrentNetwork>().unwrap(),
            get_development_key::<CurrentNetwork>(0).unwrap()
        );
    }
}
