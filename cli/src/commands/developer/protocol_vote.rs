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

use super::{DEFAULT_ENDPOINT, Developer, transfer_public::SignedOptions};

use snarkvm::{
    console::account::{AccountSignature, Identity},
    ledger::{block::BuiltinAction, committee::Committee},
    prelude::{ConsensusVersion, Field, Literal, Network, Plaintext, Value},
    synthesizer::process::aleo_protocol_controls::{
        MAX_PROTOCOL_VOTE_ENTRIES,
        NONCE_MAPPING,
        PROTOCOL_CONTROLS_PROGRAM_ID,
        ProtocolVote,
        ProtocolVoteMessage,
    },
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Args;
use indexmap::IndexMap;
#[cfg(test)]
use snarkvm::prelude::Address;
use ureq::http::Uri;

/// The default number of blocks a signed vote stays valid for (about one day).
pub const DEFAULT_EXPIRES_IN: u32 = 28_800;
/// The smallest `--expires-in`, in blocks (a few minutes): the signatures have to be collected and
/// submitted before the payload expires.
pub const MIN_EXPIRES_IN: u32 = 100;
/// The name a submission in a `protocol_vote` built-in transaction is reported under.
const PROTOCOL_VOTE_OPERATION: &str = "aleo_protocol_controls.aleo/protocol_vote";
/// The help of `--transaction-expires-in`, the expiry of a submission in a built-in transaction.
pub(super) const TRANSACTION_EXPIRES_IN_HELP: &str = "The number of blocks, from the latest block, after which the submission can no longer be included. The submission never outlives the payload";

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

/// The result of checking collected signatures over a vote against a committee.
#[derive(Debug)]
pub(super) struct Tally<N: Network> {
    pub(super) vote: ProtocolVoteMessage,
    /// What the vote does, for the report.
    description: String,
    /// The transaction that carries the submission. It decides which of the valid signatures count.
    form: SubmissionForm,
    pub(super) committee: Committee<N>,
    /// The valid signatures from committee members, with each member's stake.
    pub(super) signed: SignedStake<N>,
    /// One line per signature that does not count, saying why.
    pub(super) problems: Vec<String>,
}

impl<N: Network> Tally<N> {
    /// Checks each signature over the vote against `committee`, as the node and the program do: it must
    /// come from a committee member and verify over its signing message. A member counts once,
    /// with the stake the committee gives it. `description` says what the vote does.
    pub(super) fn new(
        committee: Committee<N>,
        vote: impl Into<ProtocolVoteMessage>,
        description: String,
        form: SubmissionForm,
        entries: Vec<(Identity<N>, AccountSignature<N>)>,
    ) -> Result<Self> {
        let vote = vote.into();
        let fields = vote.to_fields::<N>()?;
        let (signed, problems) = check_signatures(&committee, &fields, &vote.signing_bytes()?, entries);
        Ok(Self { vote, description, form, committee, signed, problems })
    }

    /// Returns the signatures that the submission counts, largest stake first. An execution counts every
    /// valid signature. A built-in transaction carries the entries that it counts, and at most
    /// `MAX_PROTOCOL_VOTE_ENTRIES` of them. The node rejects a built-in transaction in which one entry is
    /// a duplicate, not a member, or does not verify, so the signatures that do not count are left out.
    fn entries(&self) -> Vec<(Identity<N>, &AccountSignature<N>, u64)> {
        let mut entries: Vec<_> =
            self.signed.iter().map(|(address, (signature, stake))| (*address, signature, *stake)).collect();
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
        let (nonce, expires) = (self.vote.nonce(), self.vote.expires());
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
        let (signed_stake, threshold) = (self.signed_stake(), self.committee.quorum_threshold());
        lines.push(format!(
            "Signed stake: {signed_stake} of {} (threshold {threshold}): {}",
            self.committee.total_stake(),
            if signed_stake >= threshold { "reaches the quorum threshold" } else { "below the quorum threshold" }
        ));
        lines.push(
            serde_json::json!({
                "quorum": signed_stake >= threshold,
                "signers": self.entries().len(),
                "problems": self.problems,
                "stake": signed_stake,
                "threshold": threshold,
            })
            .to_string(),
        );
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
        let entries = self.entries().into_iter().map(|(address, signature, _)| (address, signature.clone())).collect();
        Ok(BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new(self.vote, entries)?)))
    }
}

/// Parses `<address> <signature>` lines. Blank lines and lines starting with `#` are skipped.
pub(super) fn parse_signature_lines<N: Network>(text: &str) -> Result<Vec<(Identity<N>, AccountSignature<N>)>> {
    text.lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(index, line)| {
            let mut words = line.split_whitespace();
            let (Some(address), Some(signature), None) = (words.next(), words.next(), words.next()) else {
                bail!("Line {}: expected `<address> <signature>`", index + 1);
            };
            let address: Identity<N> = address.parse().map_err(|_| anyhow!("Line {}: invalid address", index + 1))?;
            let signature = match address {
                Identity::Old(_) => signature.parse().map(AccountSignature::Old),
                Identity::New(_) => signature.parse().map(AccountSignature::New),
            }
            .map_err(|_| anyhow!("Line {}: invalid signature", index + 1))?;
            Ok((address, signature))
        })
        .collect()
}

/// The valid signatures from committee members, with each member's stake.
type SignedStake<N> = IndexMap<Identity<N>, (AccountSignature<N>, u64)>;

/// Checks each signature against `committee`: it must come from a committee member and
/// verify; a member counts once. Returns the valid signatures, and one line per signature that does not
/// count, saying why.
fn check_signatures<N: Network>(
    committee: &Committee<N>,
    fields: &[Field<N>],
    bytes: &[u8],
    entries: Vec<(Identity<N>, AccountSignature<N>)>,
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
        let valid = match (&address, &signature) {
            (Identity::Old(a), AccountSignature::Old(s)) => s.verify(a, fields),
            (Identity::New(a), AccountSignature::New(s)) => s.verify_vote(*a, bytes),
            _ => false,
        };
        if valid {
            signed.insert(address, (signature, *stake));
        } else {
            problems.push(format!("{address}: the signature does not match the payload"));
        }
    }
    (signed, problems)
}

/// Sends the signatures that `tally` counts in one `protocol_vote` built-in transaction, which the key of
/// `options` signs and pays for, to the node at `endpoint`, whose latest height is `height`. Refuses to send
/// signatures short of the quorum threshold. Returns the report of the tally and the result of the submission.
pub(super) fn submit_protocol_vote<N: Network>(
    tally: &Tally<N>,
    options: &SignedOptions,
    endpoint: &Uri,
    height: u32,
) -> Result<String> {
    tally.ensure_quorum()?;
    let report = tally.report();

    let BuiltinAction::ProtocolVote(vote) = tally.action()?;
    let result = options.submit_at(
        snarkvm::ledger::block::IntentAction::ProtocolVote(vote),
        PROTOCOL_VOTE_OPERATION,
        endpoint,
        Some((height, tally.vote.expires())),
    )?;
    Ok(format!("{report}\n{result}"))
}

/// Returns the height before which a block must include a submission: `expires_in` blocks after the latest
/// block, at `height`, and the expiry of the payload at the latest, since the node rejects the vote from that
/// block. Fails unless the block after the latest one can include the submission.
pub(super) fn submission_expiry(height: u32, expires_in: u32, payload_expires: u32) -> Result<u32> {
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

/// The proof system name in a proof switch literal contains single quotes.
pub(super) fn payload_instructions(vote: ProtocolVoteMessage, form: SubmissionForm) -> String {
    let (command, network, quote) = match vote {
        ProtocolVoteMessage::ProofSwitch(v) => ("proof-switch", v.network_id, '"'),
        ProtocolVoteMessage::DeploymentFreeze(v) => ("deployment-freeze", v.network_id, '\''),
    };
    let literal = vote.literal();
    let mut lines = vec![
        "Payload:".to_string(),
        format!("  {literal}"),
        String::new(),
        "Set VALIDATOR_KEY_FILE to the path of your bonded validator key.".to_string(),
    ];
    let scheme = match form {
        SubmissionForm::Execution => "legacy",
        SubmissionForm::Builtin => {
            lines.push("Set SCHEME to legacy, ml-dsa-65 or p521.".to_string());
            lines.push("If you bonded with a custom binding, add the same --public-tag or --receive-hash.".to_string());
            r#""$SCHEME""#
        }
    };
    lines.push(format!(
        r#"  snarkos developer {command} sign --network {network} --scheme {scheme} --private-key-file "$VALIDATOR_KEY_FILE" --payload {quote}{literal}{quote}"#
    ));
    lines.push(
        "Check the address against your bonded identity and return the full <address> <signature> line.".to_string(),
    );
    lines.join("\n")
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

#[cfg(test)]
pub(super) mod tests {
    use super::{
        super::{StoreFormat, transfer_public::build_transaction},
        *,
    };
    use snarkvm::{
        ledger::block::Transaction,
        prelude::{MainnetV0, PrivateKey, TestRng, Uniform},
        synthesizer::process::aleo_protocol_controls::{ProofSwitchVote, ProofSystem, filler_signature},
    };

    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::mpsc::{Receiver, channel},
    };

    type CurrentNetwork = MainnetV0;

    /// The stake unit of the sample committees.
    pub(crate) const UNIT: u64 = 1_000_000_000_000;

    /// Starts a node stub that answers GET requests as the REST API of a node does. A request whose path
    /// ends with a route gets the JSON body of that route; another path gets 404. Returns the base URL
    /// of the stub, and the paths that it is asked for.
    pub(crate) fn stub_node(routes: Vec<(String, String)>) -> (String, Receiver<String>) {
        stub_node_with(move |path| body_of(&routes, path))
    }

    /// Returns the JSON body of the route that the path of a request ends with, if there is one.
    pub(crate) fn body_of(routes: &[(String, String)], path: &str) -> Option<String> {
        routes.iter().find(|(route, _)| path.ends_with(route.as_str())).map(|(_, body)| body.clone())
    }

    /// Starts a node stub that answers a GET request with the JSON body that `respond` gives for its path,
    /// or with 404 if it gives none. Returns the base URL of the stub, and the paths that it is asked for.
    pub(crate) fn stub_node_with(
        respond: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> (String, Receiver<String>) {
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

    /// Samples keys, and a committee in which member `i` holds `(i + 1) * 10` units of stake.
    pub(crate) fn sample_committee(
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
    pub(crate) fn sample_submission(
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

    /// A vote message for the tests of `Tally`.
    fn sample_vote() -> ProtocolVoteMessage {
        let (system, action) = (ProofSystem::Varuna, ProofSwitchVote::ACTION_DISABLE);
        ProofSwitchVote { network_id: CurrentNetwork::ID, system, action, nonce: 3, expires: 1_000_000 }.into()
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
        let signed: SignedStake<CurrentNetwork> = (1..=num_signers as u64)
            .map(|stake| (Identity::Old(Address::rand(rng)), (AccountSignature::Old(signature), stake)))
            .collect();
        let total: u64 = (1..=num_signers as u64).sum();
        let of_form = |form| Tally {
            vote: sample_vote(),
            description: "a sample vote".to_string(),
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
        let carried: Vec<_> = entries.into_iter().map(|(address, signature, _)| (address, signature.clone())).collect();
        assert_eq!(protocol_vote.entries, carried);
    }

    /// A submission is valid for `--transaction-expires-in` blocks after the latest block, and no longer than
    /// its payload. It is refused if the next block cannot include it.
    #[test]
    fn test_submission_expiry() {
        let expiry = |height, expires_in, payload_expires| {
            submission_expiry(height, expires_in, payload_expires).map_err(|error| error.to_string())
        };
        assert_eq!(expiry(100, 2, 1_000_000), Ok(102));
        assert_eq!(expiry(100, 500, 1_000_000), Ok(600));
        // The payload expires first.
        assert_eq!(expiry(100, 500, 150), Ok(150));
        assert_eq!(expiry(100, 500, 102), Ok(102));
        // The next block, 101, is the first one that does not include the submission.
        assert!(expiry(100, 500, 101).unwrap_err().contains("the next block is 101"));
        assert!(expiry(100, 1, 1_000_000).unwrap_err().contains("valid before block 101"));
        assert!(expiry(u32::MAX - 1, 2, u32::MAX).unwrap_err().contains("--transaction-expires-in is too large"));
    }

    /// A node on which the paying account has another signed transaction pending answers the broadcast of a
    /// vote with 429 and the code `payer_pending`. The submission fails with an error that shows the type of
    /// error, the code and the message of the node.
    #[test]
    fn test_submission_reports_a_pending_payer() {
        let rng = &mut TestRng::default();
        let (keys, addresses, committee) = sample_committee(3, rng);
        let vote = sample_vote();
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let entries = keys
            .iter()
            .zip(&addresses)
            .map(|(key, address)| (Identity::Old(*address), AccountSignature::Old(key.sign(&fields, rng).unwrap())));
        let description = "a sample vote".to_string();
        let tally = Tally::new(committee, vote, description, SubmissionForm::Builtin, entries.collect()).unwrap();
        let transaction = sample_submission(&tally, &keys[0], rng);

        // The node answers the broadcast as the REST API does for a pending payer.
        let message = format!("The fee payer of transaction '{}' has another transaction pending", transaction.id());
        let body =
            serde_json::json!({ "message": message, "error_type": "too_many_requests", "code": "payer_pending" });
        let body = body.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/transaction/broadcast", listener.local_addr().unwrap());
        let length = body.len();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            // Read the headers, up to the empty line that ends them, then the body that they announce.
            let headers: Vec<_> =
                reader.by_ref().lines().map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
            let announced = headers.iter().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok())?
            });
            let mut request_body = vec![0; announced.unwrap_or(0)];
            let _ = reader.read_exact(&mut request_body);
            let response = format!(
                "HTTP/1.1 429 Too Many Requests\r\ncontent-type: application/json\r\nretry-after: 5\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
            );
            let _ = stream.write_all(response.as_bytes());
        });

        let broadcast = Some(Some(url.parse::<Uri>().unwrap()));
        let operation = PROTOCOL_VOTE_OPERATION.to_string();
        let error = Developer::handle_transaction::<CurrentNetwork>(
            None,
            &broadcast,
            false,
            &None,
            StoreFormat::String,
            false,
            0,
            transaction,
            operation,
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("Failed to broadcast built-in transaction"), "{error}");
        assert!(error.contains(&format!("too_many_requests (payer_pending): {message}")), "{error}");
    }
}
