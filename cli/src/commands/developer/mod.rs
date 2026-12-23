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

mod decrypt;
pub use decrypt::*;

mod deploy;
pub use deploy::*;

mod deployment_freeze;
pub use deployment_freeze::*;

mod execute;
pub use execute::*;

mod proof_switch;
pub use proof_switch::*;

mod protocol_vote;
pub use protocol_vote::*;

mod scan;
pub use scan::*;

mod staking;
pub use staking::*;

mod transfer_private;
pub use transfer_private::*;

mod transfer_public;
pub use transfer_public::*;

use crate::helpers::{
    args::{api_version_of, network_id_parser, prepare_endpoint},
    logger::initialize_terminal_logger,
};

use snarkvm::{
    ledger::{block::ConfirmedTransaction, store::helpers::memory::BlockMemory},
    package::Package,
    prelude::{query::Query, *},
    utilities::{VmHalt, try_vm_runtime},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, ValueEnum, builder::NonEmptyStringValueParser};
use colored::Colorize;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    path::PathBuf,
    str::FromStr,
    thread,
    time::{Duration, Instant},
};
use tracing::debug;
use ureq::{
    ResponseExt,
    http::{self, Uri},
};
use zeroize::Zeroize;

/// The format to store a generated transaction as.
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum StoreFormat {
    String,
    Bytes,
}

/// The API version used by an endpoint
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ApiVersion {
    V1,
    V2,
}

/// A ledger `Query` parsed from an endpoint argument, with the REST base URL when the input is a URL.
struct ParsedQuery<N: Network> {
    query: Query<N, BlockMemory<N>>,
    endpoint: Option<Uri>,
}

/// Commands to deploy and execute transactions
#[derive(Debug, Parser)]
pub enum DeveloperCommand {
    /// Derive the public address for an account key file.
    DerivePublicAddress(DerivePublicAddress),
    /// Manage public stake for legacy accounts and short identities.
    StakePublic(StakePublic),
    /// Bond credits to a validator with a signed execution: one signature, no proof. Runs the finalize of
    /// `credits.aleo/bond_public`.
    BondPublic(BondPublic),
    /// Bond credits as a validator with a signed execution: one signature, no proof. Runs the finalize of
    /// `credits.aleo/bond_validator`.
    BondValidator(BondValidator),
    /// Claim unbonded credits with a signed execution: one signature, no proof. Runs the finalize of
    /// `credits.aleo/claim_unbond_public`.
    ClaimUnbondPublic(ClaimUnbondPublic),
    /// Decrypt a ciphertext.
    Decrypt(Decrypt),
    /// Deploy a program.
    Deploy(Deploy),
    /// Vote on, or show, the deployment freeze (`aleo_protocol_controls.aleo`).
    DeploymentFreeze(DeploymentFreeze),
    /// Execute a program function.
    Execute(Execute),
    /// Vote on, or show, the proof switch: the validator vote that stops the acceptance of the proofs of a
    /// named proof system.
    ProofSwitch(ProofSwitch),
    /// Scan the node for records.
    Scan(Scan),
    /// Open or close a validator to new stakers with a signed execution: one signature, no proof. Runs
    /// the finalize of `credits.aleo/set_validator_state`.
    SetValidatorState(SetValidatorState),
    /// Execute the `credits.aleo/transfer_private` function.
    TransferPrivate(TransferPrivate),
    /// Transfer public credits with a signed execution: one signature, no proof.
    TransferPublic(TransferPublic),
    /// Unbond credits with a signed execution: one signature, no proof. Runs the finalize of
    /// `credits.aleo/unbond_public`.
    UnbondPublic(UnbondPublic),
}

/// Use the Provable explorer's API by default.
/// Note, `v2` here refers to the explorer version, not the snarkOS API version.
const DEFAULT_ENDPOINT: &str = "https://api.explorer.provable.com/v2";

#[derive(Debug, Parser)]
pub struct Developer {
    /// The specific developer command to run.
    #[clap(subcommand)]
    command: DeveloperCommand,
    /// Specify the network to create an execution for.
    /// [options: 0 = mainnet, 1 = testnet]
    #[clap(long, default_value_t=MainnetV0::ID, long, global=true, value_parser = network_id_parser())]
    network: u16,
    /// Sets verbosity of log output. By default, no logs are shown.
    #[clap(long, global = true)]
    verbosity: Option<u8>,
}

/// The key, fee and broadcast options of `snarkos developer execute`, shared with the commands that
/// build an execution.
#[derive(Debug, Args)]
#[command(
    group(clap::ArgGroup::new("mode").required(true).multiple(false)),
    group(clap::ArgGroup::new("key").required(true).multiple(false))
)]
struct ExecuteOptions {
    /// The private key used to generate the execution.
    #[clap(short = 'p', long, group = "key", value_parser=NonEmptyStringValueParser::default())]
    private_key: Option<String>,
    /// Specify the path to a file containing the account private key of the node
    #[clap(long, group = "key", value_parser=NonEmptyStringValueParser::default())]
    private_key_file: Option<String>,
    /// Use a developer validator key to generate the execution
    #[clap(long, group = "key")]
    dev_key: Option<u16>,
    /// The endpoint to query node state from and broadcast to (if set to broadcast).
    ///
    /// The given value is expected to be the base URL, e.g., "https://mynode.com", and will be extended automatically
    /// to fit the API version, network type and query. A base URL that does not end in "/v1" or "/v2" gets "/v2".
    /// For example, the base URL may extend to "https://mynode.com/v2/testnet/transaction/unconfirmed/ID" to retrieve
    /// an unconfirmed transaction on the test network.
    ///
    /// The given value may also be a JSON serialized `StaticQuery` struct.
    #[clap(short, long, alias="query", default_value=DEFAULT_ENDPOINT, verbatim_doc_comment)]
    endpoint: String,
    /// The priority fee in microcredits.
    #[clap(long, default_value_t = 0)]
    priority_fee: u64,
    /// The record to spend the fee from.
    #[clap(short, long)]
    record: Option<String>,
    /// Set the URL used to broadcast the transaction (if no value is given, the query endpoint is used).
    ///
    /// The given value is expected the full URL of the endpoint, not just the base URL, e.g., "https://mynode.com/v2/testnet/transaction/broadcast".
    #[clap(short, long, group = "mode", verbatim_doc_comment)]
    broadcast: Option<Option<Uri>>,
    /// Performs a dry-run of transaction generation.
    #[clap(short, long, group = "mode")]
    dry_run: bool,
    /// Store generated deployment transaction to a local file.
    #[clap(long, group = "mode")]
    store: Option<String>,
    /// If --store is specified, the format in which the transaction should be stored : string or
    /// bytes, by default : bytes.
    #[clap(long, value_enum, default_value_t = StoreFormat::Bytes, requires="store")]
    store_format: StoreFormat,
    /// Wait for the transaction to be accepted by the network. Requires --broadcast.
    #[clap(long, requires = "broadcast")]
    wait: bool,
    /// Timeout in seconds when waiting for transaction confirmation. Default is 60 seconds.
    #[clap(long, default_value_t = 60, requires = "wait")]
    timeout: u64,
}

impl Drop for ExecuteOptions {
    /// Zeroize the private key when the options go out of scope.
    fn drop(&mut self) {
        if let Some(mut pk) = self.private_key.take() {
            pk.zeroize()
        }
    }
}

/// The serialized REST error sent over the network.
#[derive(Debug, Deserialize)]
struct RestError {
    /// The type of error (corresponding to the HTTP status code).
    error_type: String,
    /// The top-level error message.
    message: String,
    /// A machine-readable refinement of the type of error, if the node gave one.
    #[serde(default)]
    code: Option<String>,
    /// The chain of errors that led to the top-level error.
    /// Default to an empty vector if no error chain was given.
    #[serde(default)]
    chain: Vec<String>,
}

impl RestError {
    /// Converts a `RestError` into an `anyhow::Error`.
    pub fn parse(self) -> anyhow::Error {
        let mut error: Option<anyhow::Error> = None;
        for next in self.chain.into_iter() {
            if let Some(previous) = error {
                error = Some(previous.context(next));
            } else {
                error = Some(anyhow!(next));
            }
        }

        let toplevel = match self.code {
            Some(code) => format!("{} ({code}): {}", self.error_type, self.message),
            None => format!("{}: {}", self.error_type, self.message),
        };
        if let Some(error) = error { error.context(toplevel) } else { anyhow!(toplevel) }
    }
}

impl Developer {
    /// Runs the developer subcommand chosen by the user.
    pub fn parse(self) -> Result<String> {
        if let Some(verbosity) = self.verbosity {
            initialize_terminal_logger(verbosity).with_context(|| "Failed to initialize terminal logger")?
        }

        match self.network {
            MainnetV0::ID => self.parse_inner::<MainnetV0>(),
            TestnetV0::ID => self.parse_inner::<TestnetV0>(),
            unknown_id => bail!("Unknown network ID ({unknown_id})"),
        }
    }

    /// Internal logic of [`Self::parse`] for each of the different networks.
    fn parse_inner<N: Network>(self) -> Result<String> {
        use DeveloperCommand::*;

        match self.command {
            DerivePublicAddress(derive_address) => derive_address.parse::<N>(),
            StakePublic(command) => command.parse::<N>(),
            BondPublic(bond_public) => bond_public.parse::<N>(),
            BondValidator(bond_validator) => bond_validator.parse::<N>(),
            ClaimUnbondPublic(claim_unbond_public) => claim_unbond_public.parse::<N>(),
            Decrypt(decrypt) => decrypt.parse::<N>(),
            Deploy(deploy) => deploy.parse::<N>(),
            DeploymentFreeze(deployment_freeze) => deployment_freeze.parse::<N>(),
            Execute(execute) => execute.parse::<N>(),
            ProofSwitch(proof_switch) => proof_switch.parse::<N>(),
            Scan(scan) => scan.parse::<N>(),
            SetValidatorState(set_validator_state) => set_validator_state.parse::<N>(),
            TransferPrivate(transfer_private) => transfer_private.parse::<N>(),
            TransferPublic(transfer_public) => transfer_public.parse::<N>(),
            UnbondPublic(unbond_public) => unbond_public.parse::<N>(),
        }
    }

    /// Parse the package from the directory.
    fn parse_package<N: Network>(program_id: ProgramID<N>, path: &Option<String>) -> Result<Package<N>> {
        // Instantiate a path to the directory containing the manifest file.
        let directory = match path {
            Some(path) => PathBuf::from_str(path)?,
            None => std::env::current_dir()?,
        };

        // Load the package.
        let package = Package::open(&directory)?;

        ensure!(
            package.program_id() == &program_id,
            "The program name in the package does not match the specified program name"
        );

        // Return the package.
        Ok(package)
    }

    /// Parses the record string. If the string is a ciphertext, then attempt to decrypt it.
    fn parse_record<N: Network>(private_key: &PrivateKey<N>, record: &str) -> Result<Record<N, Plaintext<N>>> {
        match record.starts_with("record1") {
            true => {
                // Parse the ciphertext.
                let ciphertext = Record::<N, Ciphertext<N>>::from_str(record)?;
                // Derive the view key.
                let view_key = ViewKey::try_from(private_key)?;
                // Decrypt the ciphertext.
                ciphertext.decrypt(&view_key)
            }
            false => Record::<N, Plaintext<N>>::from_str(record),
        }
    }

    /// Runs `operation`, which can halt the VM, and returns a halt as an error. Any other panic keeps unwinding.
    fn catch_halt<T, E: Into<anyhow::Error>>(operation: impl FnOnce() -> std::result::Result<T, E>) -> Result<T> {
        match try_vm_runtime(operation) {
            Ok(result) => result.map_err(Into::into),
            Err(payload) => match payload.downcast::<VmHalt>() {
                Ok(halt) => bail!("The program halted: {halt}"),
                Err(payload) => std::panic::resume_unwind(payload),
            },
        }
    }

    /// Parses an endpoint URL or a JSON static query.
    ///
    /// Endpoint URLs are normalized before `Query::from_str`.
    fn parse_query<N: Network>(input: &str) -> Result<ParsedQuery<N>> {
        let input = input.trim();

        // JSON static queries are not endpoint URLs, so they skip URI normalization.
        if input.starts_with('{') {
            let query = Query::<N, BlockMemory<N>>::from_str(input)?;
            return Ok(ParsedQuery { query, endpoint: None });
        }

        let endpoint = prepare_endpoint(input.parse().with_context(|| "Invalid endpoint URL")?)?;
        let query = Query::<N, BlockMemory<N>>::from_str(&endpoint.to_string())?;
        Ok(ParsedQuery { query, endpoint: Some(endpoint) })
    }

    /// Builds the full endpoint Uri from the base and path. Used internally for all REST API calls (copied from `snarkvm_ledger_query::Query`).
    /// This will add the API version number and network name to the resulting endpoint URL.
    ///
    /// # Arguments
    ///  - `base_url`: the hostname (and path prefix) of the node to query. this must exclude the network name.
    ///  - `route`: the route to the endpoint (e.g., `stateRoot/latest`). This cannot start with a slash.
    ///
    /// # Returns
    /// The full endpoint Uri and the API version used by it.
    fn build_endpoint<N: Network>(base_url: &http::Uri, route: &str) -> Result<(String, ApiVersion)> {
        // This function is only called internally but check for additional sanity.
        ensure!(!route.starts_with('/'), "path cannot start with a slash");

        let api_version = api_version_of(base_url.path())
            .context("The endpoint URL must end in an API version (v1 or v2). Use `prepare_endpoint` first")?;

        // Work around a bug in the `http` crate where empty paths will be set to '/'
        // but other paths are not appended with a slash.
        // See https://github.com/hyperium/http/issues/507
        let sep = if base_url.path().ends_with('/') { "" } else { "/" };

        // Build "{base}/{network}/{route}"
        Ok((format!("{base_url}{sep}{network}/{route}", network = N::SHORT_NAME), api_version))
    }

    /// Converts the returned JSON error (if any) into an anyhow Error chain.
    /// If the error was 404, this simply returns `Ok(None)`.
    fn handle_ureq_result(result: Result<http::Response<ureq::Body>>) -> Result<Option<ureq::Body>> {
        let response = result?;
        Self::warn_if_deprecated(&response);

        if response.status().is_success() {
            Ok(Some(response.into_body()))
        } else if response.status() == http::StatusCode::NOT_FOUND {
            Ok(None)
        } else {
            // V2 returns the error in JSON format.
            let is_json = response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .map(|ct| ct.contains("json"))
                .unwrap_or(false);

            if is_json {
                let rest_error: RestError =
                    response.into_body().read_json().with_context(|| "Failed to parse error JSON")?;

                Err(rest_error.parse())
            } else {
                // V1 returns the error message a string.
                let err_msg = response.into_body().read_to_string()?;
                Err(anyhow!(err_msg))
            }
        }
    }

    /// Warns when a response reports that its endpoint is deprecated.
    ///
    /// A deprecated endpoint sends a `Deprecation` header (RFC 9745), and may link a migration guide
    /// in a `Link` header with relation type `deprecation`.
    fn warn_if_deprecated(response: &http::Response<ureq::Body>) {
        if !response.headers().contains_key("deprecation") {
            return;
        }
        let path = response.get_uri().path();
        match Self::deprecation_link(response.headers()) {
            Some(url) => eprintln!("⚠️  {path} is deprecated and will be removed. See how to migrate: {url}"),
            None => eprintln!("⚠️  {path} is deprecated and will be removed."),
        }
    }

    /// Returns the target of the first `Link` with relation type `deprecation`, if any.
    fn deprecation_link(headers: &http::HeaderMap) -> Option<String> {
        headers
            .get_all(http::header::LINK)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .find(|link| {
                link.split(';').skip(1).any(|param| {
                    let param = param.trim();
                    param == "rel=\"deprecation\"" || param == "rel=deprecation"
                })
            })
            .and_then(|link| link.split_once('<')?.1.split_once('>').map(|(url, _)| url.trim().to_owned()))
    }

    /// Helper function to send a POST request with a JSON body to an endpoint and await a JSON response.
    fn http_post_json<I: Serialize, O: DeserializeOwned>(path: &str, arg: &I) -> Result<Option<O>> {
        debug!("Issuing POST request to \"{path}\"");

        let result =
            ureq::post(path).config().http_status_as_error(false).build().send_json(arg).map_err(|err| err.into());

        match Self::handle_ureq_result(result).with_context(|| format!("HTTP POST request to {path} failed"))? {
            Some(mut body) => {
                let json = body.read_json().with_context(|| format!("Failed to parse JSON response from {path}"))?;
                Ok(Some(json))
            }
            None => Ok(None),
        }
    }

    /// Helper function to send a GET request to an endpoint and await a JSON response.
    fn http_get_json<N: Network, O: DeserializeOwned>(base_url: &http::Uri, route: &str) -> Result<Option<O>> {
        let (endpoint, _api_version) = Self::build_endpoint::<N>(base_url, route)?;
        debug!("Issuing GET request to \"{endpoint}\"");

        let result = ureq::get(&endpoint).config().http_status_as_error(false).build().call().map_err(|err| err.into());

        match Self::handle_ureq_result(result).with_context(|| format!("HTTP GET request to {endpoint} failed"))? {
            Some(mut body) => {
                let json =
                    body.read_json().with_context(|| format!("Failed to parse JSON response from {endpoint}"))?;
                Ok(Some(json))
            }
            None => Ok(None),
        }
    }

    /// Waits for a transaction to be confirmed in a block, and returns the confirmed transaction.
    ///
    /// For a rejected transaction, `transaction/confirmed/{id}` with the original ID returns the
    /// confirmed transaction with a rejected type.
    fn wait_for_transaction_confirmation<N: Network>(
        endpoint: &Uri,
        transaction_id: &N::TransactionID,
        timeout_seconds: u64,
    ) -> Result<ConfirmedTransaction<N>> {
        // The polled URL, not the broadcast URL, decides how a response is read.
        let api_version = api_version_of(endpoint.path()).context("The endpoint URL must end in an API version")?;
        let start_time = Instant::now();
        let timeout_duration = Duration::from_secs(timeout_seconds);
        let poll_interval = Duration::from_secs(1); // Poll every second

        while start_time.elapsed() < timeout_duration {
            // Check if transaction exists in a confirmed block
            let result = Self::http_get_json::<N, ConfirmedTransaction<N>>(
                endpoint,
                &format!("transaction/confirmed/{transaction_id}"),
            );

            match api_version {
                ApiVersion::V1 => match result {
                    Ok(Some(confirmed)) => return Ok(confirmed),
                    Ok(None) => {
                        // Transaction not found yet, continue polling.
                    }
                    Err(err) => {
                        // The V1 API returns 500 on missing transactions. Retroy on any error.
                        eprintln!("Got error when fetching transaction ({err}). Will retry...");
                    }
                },
                ApiVersion::V2 => {
                    // With the V2 API, we can differentiate between benign errors and fatal errors.
                    match result.with_context(|| "Failed to check transaction status")? {
                        Some(confirmed) => return Ok(confirmed),
                        None => {
                            // Transaction not found yet, continue polling.
                        }
                    }
                }
            }

            thread::sleep(poll_interval);
        }

        // Timeout reached
        bail!("❌ Transaction {transaction_id} was not confirmed within {timeout_seconds} seconds");
    }

    /// Fails if the confirmed transaction was rejected.
    ///
    /// A rejected transaction is still included in a block, but only its fee is applied.
    fn ensure_accepted<N: Network>(
        confirmed: &ConfirmedTransaction<N>,
        transaction_id: &N::TransactionID,
    ) -> Result<()> {
        match confirmed {
            ConfirmedTransaction::AcceptedDeploy(..)
            | ConfirmedTransaction::AcceptedExecute(..)
            | ConfirmedTransaction::AcceptedSignedExecution(..)
            | ConfirmedTransaction::AcceptedBuiltin(..) => Ok(()),
            ConfirmedTransaction::RejectedDeploy(..) => {
                bail!("❌ Deployment {transaction_id} was rejected, and only its fee was paid")
            }
            ConfirmedTransaction::RejectedExecute(..) => {
                bail!("❌ Execution {transaction_id} was rejected, and only its fee was paid")
            }
            ConfirmedTransaction::RejectedSignedExecution(..) => {
                bail!("❌ Signed execution {transaction_id} was rejected, and only its fee was paid")
            }
            ConfirmedTransaction::RejectedBuiltin(..) => {
                bail!("❌ Built-in transaction {transaction_id} was rejected, and only its fee was paid")
            }
        }
    }

    /// Gets the latest eidtion of an Aleo program.
    fn get_latest_edition<N: Network>(endpoint: &Uri, program_id: &ProgramID<N>) -> Result<u16> {
        match Self::http_get_json::<N, _>(endpoint, &format!("program/{program_id}/latest_edition"))? {
            Some(edition) => Ok(edition),
            None => bail!("Got unexpected 404 response"),
        }
    }

    /// Gets the value of `program_id/mapping[key]`, or `None` if the mapping has no such key.
    fn get_mapping_value<N: Network>(
        endpoint: &Uri,
        program_id: &str,
        mapping: &str,
        key: impl std::fmt::Display,
    ) -> Result<Option<Value<N>>> {
        // If no such key exists, the node returns status code 200 with `null` as the response body.
        // Nodes should never return 404 for this endpoint.
        Self::http_get_json::<N, Option<Value<N>>>(endpoint, &format!("program/{program_id}/mapping/{mapping}/{key}"))?
            .ok_or_else(|| anyhow!("Got unexpected 404 error when fetching {program_id}/{mapping}"))
    }

    /// Gets the public account balance of an Aleo Address (in microcredits).
    fn get_public_balance<N: Network>(endpoint: &Uri, address: &impl std::fmt::Display) -> Result<Option<u64>> {
        // Request the balance from the endpoint.
        let result = Self::get_mapping_value::<N>(endpoint, "credits.aleo", "account", address)?;

        // Return the balance in microcredits.
        match result {
            Some(Value::Plaintext(Plaintext::Literal(Literal::<N>::U64(amount), _))) => Ok(Some(*amount)),
            Some(..) => bail!("Failed to deserialize balance for {address}"),
            None => Ok(None),
        }
    }

    /// Determine if the transaction should be broadcast or displayed to user.
    ///
    /// This function expects that exactly one of `dry_run`, `store`, and `broadcast` are `true` (or `Some`).
    /// `endpoint` is the REST base URL used to query node state, or `None` for a static query.
    /// `broadcast` can be set to `Some(None)` to broadcast using the query endpoint.
    /// Alternatively, it can be set to `Some(Some(url))` to providifferent
    /// endpoint than that used for querying.
    #[allow(clippy::too_many_arguments)]
    fn handle_transaction<N: Network>(
        endpoint: Option<&Uri>,
        broadcast: &Option<Option<Uri>>,
        dry_run: bool,
        store: &Option<String>,
        store_format: StoreFormat,
        wait: bool,
        timeout: u64,
        transaction: Transaction<N>,
        operation: String,
    ) -> Result<String> {
        // Get the transaction id.
        let transaction_id = transaction.id();

        // Ensure the transaction is not a fee transaction.
        ensure!(!transaction.is_fee(), "The transaction is a fee transaction and cannot be broadcast");

        // Determine if the transaction should be stored.
        if let Some(path) = store {
            match PathBuf::from_str(path) {
                Ok(file_path) => {
                    match store_format {
                        StoreFormat::Bytes => {
                            let transaction_bytes = transaction.to_bytes_le()?;
                            std::fs::write(&file_path, transaction_bytes)?;
                        }
                        StoreFormat::String => {
                            let transaction_string = transaction.to_string();
                            std::fs::write(&file_path, transaction_string)?;
                        }
                    }

                    println!(
                        "Transaction {transaction_id} was stored to {} as {:?}",
                        file_path.display(),
                        store_format
                    );
                }
                Err(err) => {
                    println!("The transaction was unable to be stored due to: {err}");
                }
            }
        };

        // Determine if the transaction should be broadcast to the network.
        if let Some(broadcast_value) = broadcast {
            let broadcast_endpoint = if let Some(url) = broadcast_value {
                debug!("Using custom endpoint for broadcasting: {url}");
                url.to_string()
            } else {
                let endpoint = endpoint
                    .context("Cannot broadcast a transaction built from a static query without a broadcast URL")?;
                Self::build_endpoint::<N>(endpoint, "transaction/broadcast")?.0
            };

            let result: Result<String> = match Self::http_post_json(&broadcast_endpoint, &transaction) {
                Ok(Some(s)) => Ok(s),
                Ok(None) => Err(anyhow!("Got unexpected 404 error")),
                Err(err) => Err(err),
            };

            match result {
                Ok(response_string) => {
                    ensure!(
                        response_string == transaction_id.to_string(),
                        "The response does not match the transaction id. ({response_string} != {transaction_id})"
                    );

                    match transaction {
                        Transaction::Deploy(..) => {
                            println!(
                                "⌛ Deployment {transaction_id} ('{}') has been broadcast to {}.",
                                operation.bold(),
                                broadcast_endpoint
                            )
                        }
                        Transaction::Execute(..) => {
                            println!(
                                "⌛ Execution {transaction_id} ('{}') has been broadcast to {}.",
                                operation.bold(),
                                broadcast_endpoint
                            )
                        }
                        Transaction::SignedExecution(..) => {
                            println!(
                                "⌛ Signed execution {transaction_id} ('{}') has been broadcast to {}.",
                                operation.bold(),
                                broadcast_endpoint
                            )
                        }
                        Transaction::Builtin(..) => {
                            println!(
                                "⌛ Built-in transaction {transaction_id} ('{}') has been broadcast to {}.",
                                operation.bold(),
                                broadcast_endpoint
                            )
                        }
                        Transaction::Fee(..) => unreachable!(),
                    }

                    // If wait is enabled, wait for transaction confirmation
                    if wait {
                        let endpoint = endpoint
                            .context("Cannot wait for confirmation of a transaction built from a static query")?;
                        println!("⏳ Waiting for transaction confirmation (timeout: {timeout}s)...");
                        let confirmed =
                            Self::wait_for_transaction_confirmation::<N>(endpoint, &transaction_id, timeout)?;
                        Self::ensure_accepted(&confirmed, &transaction_id)?;

                        match transaction {
                            Transaction::Deploy(..) => {
                                println!("✅ Deployment {transaction_id} ('{}') confirmed!", operation.bold())
                            }
                            Transaction::Execute(..) => {
                                println!("✅ Execution {transaction_id} ('{}') confirmed!", operation.bold())
                            }
                            Transaction::SignedExecution(..) => {
                                println!("✅ Signed execution {transaction_id} ('{}') confirmed!", operation.bold())
                            }
                            Transaction::Builtin(..) => {
                                println!("✅ Built-in transaction {transaction_id} ('{}') confirmed!", operation.bold())
                            }
                            Transaction::Fee(..) => unreachable!(),
                        }
                    }
                }
                Err(error) => match transaction {
                    Transaction::Deploy(..) => {
                        return Err(error.context(anyhow!(
                            "Failed to deploy '{op}' to {broadcast_endpoint}",
                            op = operation.bold()
                        )));
                    }
                    Transaction::Execute(..) => {
                        return Err(error.context(anyhow!(
                            "Failed to broadcast execution '{op}' to {broadcast_endpoint}",
                            op = operation.bold()
                        )));
                    }
                    Transaction::SignedExecution(..) => {
                        return Err(error.context(anyhow!(
                            "Failed to broadcast signed execution '{op}' to {broadcast_endpoint}",
                            op = operation.bold()
                        )));
                    }
                    Transaction::Builtin(..) => {
                        return Err(error.context(anyhow!(
                            "Failed to broadcast built-in transaction '{op}' to {broadcast_endpoint}",
                            op = operation.bold()
                        )));
                    }
                    Transaction::Fee(..) => unreachable!(),
                },
            };

            // Output the transaction id.
            Ok(transaction_id.to_string())
        } else if dry_run {
            // Output the transaction string.
            Ok(transaction.to_string())
        } else {
            Ok("".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use snarkvm::{
        console::network::TestnetV0,
        ledger::test_helpers::{
            CurrentNetwork,
            sample_execution_transaction_with_fee,
            sample_fee_public_transaction,
            sample_rejected_deployment,
            sample_rejected_execution,
        },
        prelude::query::QueryTrait,
    };

    const STATIC_QUERY: &str =
        r#"{"state_root": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#;

    #[test]
    fn test_parse_query_static() {
        let ParsedQuery { query, endpoint } = Developer::parse_query::<TestnetV0>(STATIC_QUERY).unwrap();
        assert!(matches!(query, Query::STATIC(_)));
        assert!(endpoint.is_none());
        assert_eq!(query.current_block_height().unwrap(), 14);
    }

    #[test]
    fn test_parse_query_static_invalid() {
        let json = r#"{"invalid_key": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#;
        assert!(Developer::parse_query::<TestnetV0>(json).is_err());
    }

    #[test]
    fn test_parse_query_rest_defaults_scheme_and_version() {
        // The unversioned routes serve the deprecated v1 API, so v2 is requested explicitly.
        let ParsedQuery { query, endpoint } = Developer::parse_query::<TestnetV0>("localhost:3030").unwrap();
        assert!(matches!(query, Query::REST(_)));
        assert_eq!(endpoint.unwrap(), "http://localhost:3030/v2/");
    }

    #[test]
    fn test_parse_query_rest_keeps_https_path() {
        let ParsedQuery { query, endpoint } = Developer::parse_query::<TestnetV0>(DEFAULT_ENDPOINT).unwrap();
        assert!(matches!(query, Query::REST(_)));
        assert_eq!(endpoint.unwrap(), DEFAULT_ENDPOINT);
    }

    /// Ensure that an endpoint must name an API version. `prepare_endpoint` adds one.
    #[test]
    fn test_build_endpoint_requires_version() {
        for base_uri_str in ["http://localhost:3030", "http://localhost:3030/", "http://localhost:3030/dev2"] {
            let base_uri = Uri::try_from(base_uri_str).unwrap();
            assert!(Developer::build_endpoint::<CurrentNetwork>(&base_uri, "transaction/broadcast").is_err());
        }
    }

    #[test]
    fn test_deprecation_link() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(Developer::deprecation_link(&headers), None);

        headers.append(http::header::LINK, "<https://example.com/next>; rel=\"next\"".parse().unwrap());
        assert_eq!(Developer::deprecation_link(&headers), None);

        headers.append(
            http::header::LINK,
            "<https://example.com/a>; rel=\"alternate\", <https://example.com/migrate>; rel=\"deprecation\""
                .parse()
                .unwrap(),
        );
        assert_eq!(Developer::deprecation_link(&headers).as_deref(), Some("https://example.com/migrate"));
    }

    /// Ensure that the V1 endpoints work as expected.
    #[test]
    fn test_build_endpoint_v1() {
        let base_uri_str = "http://localhost:3030/v1";
        let base_uri = Uri::try_from(base_uri_str).unwrap();
        let (endpoint, api_version) =
            Developer::build_endpoint::<CurrentNetwork>(&base_uri, "transaction/broadcast").unwrap();

        assert_eq!(endpoint, format!("{base_uri_str}/{}/transaction/broadcast", CurrentNetwork::SHORT_NAME));
        assert_eq!(api_version, ApiVersion::V1);
    }

    /// Ensure that the V2 endpoints work as expected.
    #[test]
    fn test_build_endpoint_v2() {
        let base_uri_str = "http://localhost:3030/v2";
        let base_uri = Uri::try_from(base_uri_str).unwrap();
        let (endpoint, api_version) =
            Developer::build_endpoint::<CurrentNetwork>(&base_uri, "transaction/broadcast").unwrap();

        assert_eq!(endpoint, format!("{base_uri_str}/{}/transaction/broadcast", CurrentNetwork::SHORT_NAME));
        assert_eq!(api_version, ApiVersion::V2);
    }

    #[test]
    fn test_catch_halt_returns_the_result() {
        assert_eq!(Developer::catch_halt(|| Ok::<_, anyhow::Error>(7)).expect("The operation succeeds"), 7);
        assert_eq!(Developer::catch_halt(|| -> Result<()> { bail!("an error") }).unwrap_err().to_string(), "an error");
    }

    #[test]
    fn test_catch_halt_returns_a_halt_as_an_error() {
        let error = Developer::catch_halt(|| Ok::<_, anyhow::Error>(Field::<CurrentNetwork>::one() / Field::zero()))
            .expect_err("A division by zero halts");
        assert!(error.to_string().starts_with("The program halted: Field division by zero"), "{error}");
    }

    #[test]
    fn test_catch_halt_resumes_other_panics() {
        let payload = std::panic::catch_unwind(|| Developer::catch_halt(|| -> Result<()> { panic!("a bug") }))
            .expect_err("A panic that is not a halt keeps unwinding");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"a bug"));
    }

    /// Reads a confirmed transaction from its JSON, as `wait_for_transaction_confirmation` does.
    fn from_response(confirmed: &ConfirmedTransaction<CurrentNetwork>) -> ConfirmedTransaction<CurrentNetwork> {
        serde_json::from_str(&serde_json::to_string(confirmed).unwrap()).unwrap()
    }

    #[test]
    fn test_ensure_accepted_accepts_an_accepted_execution() {
        let rng = &mut TestRng::default();
        let transaction = sample_execution_transaction_with_fee(false, rng, 0);
        let transaction_id = transaction.id();
        let confirmed = ConfirmedTransaction::accepted_execute(0, transaction, vec![]).unwrap();

        Developer::ensure_accepted(&from_response(&confirmed), &transaction_id).unwrap();
    }

    #[test]
    fn test_ensure_accepted_fails_on_a_rejected_execution() {
        let rng = &mut TestRng::default();
        let fee = sample_fee_public_transaction(rng);
        let rejected = sample_rejected_execution(rng);
        let transaction_id = rejected.to_unconfirmed_id(&fee.fee_transition()).unwrap().into();
        let confirmed = ConfirmedTransaction::rejected_execute(0, fee, rejected, vec![]).unwrap();

        let error = Developer::ensure_accepted(&from_response(&confirmed), &transaction_id).unwrap_err();
        assert_eq!(error.to_string(), format!("❌ Execution {transaction_id} was rejected, and only its fee was paid"));
    }

    #[test]
    fn test_ensure_accepted_fails_on_a_rejected_deployment() {
        let rng = &mut TestRng::default();
        let fee = sample_fee_public_transaction(rng);
        let rejected = sample_rejected_deployment(1, 0, false, rng);
        let transaction_id = rejected.to_unconfirmed_id(&fee.fee_transition()).unwrap().into();
        let confirmed = ConfirmedTransaction::rejected_deploy(0, fee, rejected, vec![]).unwrap();

        let error = Developer::ensure_accepted(&from_response(&confirmed), &transaction_id).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("❌ Deployment {transaction_id} was rejected, and only its fee was paid")
        );
    }
}
