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
    StoreFormat,
    protocol_vote::{activation, endpoint_uri, fetch_height, submission_expiry},
};
use crate::helpers::{args::parse_private_key, dev::get_development_key};
use clap::builder::NonEmptyStringValueParser;
#[cfg(test)]
use snarkvm::ledger::block::BuiltinAction;
use snarkvm::prelude::{Identifier, ProgramID};
use std::str::FromStr;
use zeroize::Zeroize;

use snarkvm::{
    circuit::{Aleo, AleoTestnetV0, AleoV0},
    console::account::{IdentitySigningKey, ReceiveHash},
    ledger::block::{
        BuiltinScheme,
        Identity,
        IntentAction,
        IntentBody,
        ProtocolVoteMessage,
        SignedCall,
        SignedFunction,
        SignedIntent,
    },
    prelude::{
        Address,
        Literal,
        MainnetV0,
        MlDsa65SigningKey,
        Network,
        P521SigningKey,
        Plaintext,
        PrivateKey,
        Process,
        ShortIdentity,
        TestnetV0,
        Transaction,
    },
    synthesizer::program::StackTrait,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::{CryptoRng, Rng, RngExt};
use std::{any::Any, fs, path::PathBuf};
use ureq::http::Uri;
use zeroize::Zeroizing;

/// The default number of blocks, from the latest block, before the transaction expires (about 15 minutes).
pub(super) const DEFAULT_TRANSACTION_EXPIRES_IN: u32 = 300;
/// The smallest expiry of a signed transaction, in blocks from the latest block (`--expires-in`, and
/// `--transaction-expires-in` of a vote submission): the transaction can enter the block after the latest
/// one only if it expires later than that block.
pub(super) const MIN_TRANSACTION_EXPIRES_IN: u32 = 2;

/// Fails unless a signed transaction that expires `expires_in` blocks after the latest block can enter
/// the next block. `flag` names the option that sets `expires_in`.
pub(super) fn ensure_transaction_expires_in(expires_in: u32, flag: &str) -> Result<()> {
    ensure!(expires_in >= MIN_TRANSACTION_EXPIRES_IN, "{flag} must be at least {MIN_TRANSACTION_EXPIRES_IN} blocks");
    Ok(())
}

/// The edition of `credits.aleo` that the commands call.
const CREDITS_EDITION: u16 = 0;

#[derive(Clone, Copy, Debug, ValueEnum, Default)]
enum SigningScheme {
    #[default]
    Legacy,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    P521,
}

#[derive(Debug, Args)]
pub(super) struct KeyFile {
    /// The file containing an Aleo private key, a hex ML-DSA-65 seed (32 bytes), or a hex P-521 scalar (66 bytes).
    #[arg(long)]
    private_key_file: PathBuf,
    #[command(flatten)]
    details: KeyDetails,
}

#[derive(Clone, Debug, Args, Default)]
pub(super) struct KeyDetails {
    /// Supply the 64-byte hex receive hash from the wallet.
    #[arg(long, value_parser = crate::helpers::args::receive_hash)]
    receive_hash: Option<ReceiveHash>,
    /// Public-only identity tag as 64 hex-encoded bytes. Keep the tag with your backup.
    #[arg(long, conflicts_with = "receive_hash", value_parser = crate::helpers::args::public_tag)]
    public_tag: Option<ReceiveHash>,
    /// The signing scheme of the account key.
    #[arg(long, value_enum, default_value = "legacy")]
    scheme: SigningScheme,
}

/// Derives the public address for an account key.
#[derive(Debug, Parser)]
pub struct DerivePublicAddress {
    #[command(flatten)]
    key: KeyFile,
}

impl DerivePublicAddress {
    pub fn parse<N: Network>(self) -> Result<String> {
        let (address, _) = self.key.details.identity(&self.key.read::<N>()?)?;
        Ok(address.to_string())
    }
}

/// Transfers public credits between legacy and short identities, or between short identities.
#[derive(Debug, Parser)]
pub struct TransferPublic {
    #[command(flatten)]
    options: SignedOptions,
    /// The legacy address or short identity receiving the transfer.
    #[arg(long)]
    recipient: String,
    /// The amount to transfer in microcredits.
    #[arg(long)]
    amount: u64,
}

/// Manages public stake for legacy addresses and short identities from V25.
#[derive(Debug, Parser)]
#[command(subcommand_precedence_over_arg = true)]
pub struct StakePublic {
    #[command(flatten)]
    options: SignedOptions,
    #[command(subcommand)]
    action: StakeAction,
}

#[derive(Debug, Args)]
pub struct BondValidatorArgs {
    /// The legacy address or short identity authorized to withdraw the bond.
    #[arg(long)]
    withdrawal: String,
    /// The bond amount in microcredits.
    #[arg(long)]
    amount: u64,
    /// The validator commission percentage.
    #[arg(long)]
    commission: u8,
}

#[derive(Debug, Args)]
pub struct BondPublicArgs {
    /// The validator receiving the stake.
    #[arg(long)]
    validator: String,
    /// The withdrawal address. Delegators can designate a legacy, P-521, or ML-DSA-65 wallet.
    #[arg(long)]
    withdrawal: String,
    /// The bond amount in microcredits.
    #[arg(long)]
    amount: u64,
}

#[derive(Debug, Args)]
pub struct UnbondPublicArgs {
    /// The legacy address or short identity that bonded the stake.
    #[arg(long)]
    staker: String,
    /// The amount to unbond in microcredits.
    #[arg(long)]
    amount: u64,
}

#[derive(Debug, Args)]
pub struct ClaimUnbondPublicArgs {
    /// The legacy address or short identity that bonded the stake.
    #[arg(long)]
    staker: String,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("state").required(true).multiple(false)))]
pub struct SetValidatorStateArgs {
    #[arg(long,action=clap::ArgAction::Set,group="state")]
    is_open: Option<bool>,
    /// Accept delegations.
    #[arg(long, group = "state")]
    open: bool,
    /// Refuse new delegations.
    #[arg(long, group = "state")]
    closed: bool,
}

#[derive(Debug, Subcommand)]
pub(super) enum StakeAction {
    /// Registers or adds stake to a validator.
    BondValidator(BondValidatorArgs),
    /// Delegates stake from a legacy address or a short identity to a validator.
    BondPublic(BondPublicArgs),
    /// Starts unbonding a position delegated to a validator.
    UnbondPublic(UnbondPublicArgs),
    /// Claims a matured unbonding withdrawal.
    ClaimUnbondPublic(ClaimUnbondPublicArgs),
    /// Sets whether a validator accepts delegations.
    SetValidatorState(SetValidatorStateArgs),
}

/// The key, fee, expiry and broadcast options of each command that sends a signed execution.
#[derive(Debug, Args)]
#[command(
    group(clap::ArgGroup::new("mode").required(true).multiple(false)),
    group(clap::ArgGroup::new("key").required(true).multiple(false))
)]
pub(super) struct SignedOptions {
    #[command(flatten)]
    pub(super) details: KeyDetails,
    /// The exclusive expiry height.
    #[arg(long, conflicts_with = "expires_in")]
    pub(super) expires_at: Option<u32>,
    /// The number of blocks, from the latest block, after which the transaction can no longer be included.
    #[clap(long, default_value_t = DEFAULT_TRANSACTION_EXPIRES_IN, value_parser=clap::value_parser!(u32).range(2..))]
    pub(super) expires_in: u32,
    /// The private key that signs the transaction and pays its fee.
    #[clap(short = 'p', long, group = "key", value_parser=NonEmptyStringValueParser::default())]
    pub(super) private_key: Option<String>,
    /// Specify the path to a file containing the private key that signs the transaction and pays its fee.
    #[clap(long, group = "key", value_parser=NonEmptyStringValueParser::default())]
    pub(super) private_key_file: Option<String>,
    /// Use a developer validator key to sign the transaction.
    #[clap(long, group = "key")]
    pub(super) dev_key: Option<u16>,
    /// The endpoint to query node state from and broadcast to (if set to broadcast).
    ///
    /// The given value is expected to be the base URL, e.g., "https://mynode.com", and will be extended automatically
    /// to fit the API version, network type and query. A base URL that does not end in "/v1" or "/v2" gets "/v2".
    #[clap(short, long, alias="query", default_value=DEFAULT_ENDPOINT, verbatim_doc_comment)]
    pub(super) endpoint: String,
    /// The priority fee in microcredits.
    #[clap(long, default_value_t = 0)]
    pub(super) priority_fee: u64,
    /// Set the URL used to broadcast the transaction (if no value is given, the query endpoint is used).
    ///
    /// The given value is expected the full URL of the endpoint, not just the base URL, e.g., "https://mynode.com/v2/testnet/transaction/broadcast".
    #[clap(short, long, group = "mode", verbatim_doc_comment)]
    pub(super) broadcast: Option<Option<Uri>>,
    /// Performs a dry-run of transaction generation.
    #[clap(short, long, group = "mode")]
    pub(super) dry_run: bool,
    /// Store generated transaction to a local file.
    #[clap(long, group = "mode")]
    pub(super) store: Option<String>,
    /// If --store is specified, the format in which the transaction should be stored : string or
    /// bytes, by default : bytes.
    #[clap(long, value_enum, default_value_t = StoreFormat::Bytes, requires="store")]
    pub(super) store_format: StoreFormat,
    /// Wait for the transaction to be accepted by the network, and fail if it is rejected. Requires --broadcast.
    #[clap(long, requires = "broadcast")]
    pub(super) wait: bool,
    /// Timeout in seconds when waiting for transaction confirmation. Default is 60 seconds.
    #[clap(long, default_value_t = 60, requires = "wait")]
    pub(super) timeout: u64,
}

impl Drop for SignedOptions {
    /// Zeroize the private key when the options go out of scope.
    fn drop(&mut self) {
        if let Some(mut pk) = self.private_key.take() {
            pk.zeroize()
        }
    }
}

impl SignedOptions {
    /// Returns the key that signs the transaction. Unlike [`parse_private_key`], this prints no key.
    pub(super) fn private_key<N: Network>(&self) -> Result<PrivateKey<N>> {
        match self.dev_key {
            Some(index) => get_development_key(index),
            None => parse_private_key::<N>(self.private_key.clone(), self.private_key_file.clone(), None),
        }
    }

    fn signing_key<N: Network>(&self) -> Result<SigningKey<N>> {
        if self.details.is_legacy() {
            return Ok(SigningKey::Legacy(self.private_key()?));
        }
        let path = self.private_key_file.as_ref().context("Identity keys require --private-key-file")?;
        self.details.read(std::path::Path::new(path))
    }

    pub(super) fn send<N: Network>(&self, call: SignedCall<N>) -> Result<String> {
        self.submit(IntentAction::Call(call), "credits.aleo public call")
    }
}

enum SigningKey<N: Network> {
    Legacy(PrivateKey<N>),
    MlDsa65(Box<MlDsa65SigningKey>),
    P521(Box<P521SigningKey>),
}

impl KeyFile {
    pub(super) fn sign_vote<N: Network>(&self, vote: &ProtocolVoteMessage) -> Result<String> {
        use snarkvm::console::account::IdentitySignature;
        let key = self.read::<N>()?;
        let (identity, receive_hash) = self.details.identity(&key)?;
        let signature = match key {
            SigningKey::Legacy(key) => key.sign(&vote.to_fields::<N>()?, &mut rand::rng())?.to_string(),
            SigningKey::P521(key) => {
                IdentitySignature::sign_vote(IdentitySigningKey::P521(&key), receive_hash, &vote.signing_bytes()?)?
                    .to_string()
            }
            SigningKey::MlDsa65(key) => {
                IdentitySignature::sign_vote(IdentitySigningKey::MlDsa65(&key), receive_hash, &vote.signing_bytes()?)?
                    .to_string()
            }
        };
        Ok(format!("{identity} {signature}"))
    }

    fn read<N: Network>(&self) -> Result<SigningKey<N>> {
        self.details.read(&self.private_key_file)
    }
}

impl KeyDetails {
    pub(super) fn is_legacy(&self) -> bool {
        matches!(self.scheme, SigningScheme::Legacy) && self.public_tag.is_none() && self.receive_hash.is_none()
    }

    fn read<N: Network>(&self, path: &std::path::Path) -> Result<SigningKey<N>> {
        let contents = Zeroizing::new(fs::read_to_string(path).context("Failed to read the signing key file")?);
        let encoded = contents.trim();

        match self.scheme {
            SigningScheme::Legacy => {
                Ok(SigningKey::Legacy(encoded.parse().map_err(|_| anyhow!("Invalid Aleo private key"))?))
            }
            SigningScheme::MlDsa65 => crate::helpers::args::ml_dsa_signing_key(encoded).map(SigningKey::MlDsa65),
            SigningScheme::P521 => crate::helpers::args::p521_signing_key(encoded).map(SigningKey::P521),
        }
    }

    fn identity<N: Network>(&self, key: &SigningKey<N>) -> Result<(Identity<N>, ReceiveHash)> {
        ensure!(
            (self.public_tag.is_none() && self.receive_hash.is_none()) || !matches!(key, SigningKey::Legacy(_)),
            "Legacy accounts have no public tag or receive hash"
        );
        let receive_hash = self.receive_hash.or(self.public_tag).unwrap_or(ReceiveHash::ZERO_TAG);
        let address = match key {
            SigningKey::Legacy(key) => Identity::Old(Address::try_from(key)?),
            SigningKey::MlDsa65(key) => {
                Identity::New(ShortIdentity::from_signer(IdentitySigningKey::MlDsa65(key), receive_hash))
            }
            SigningKey::P521(key) => {
                Identity::New(ShortIdentity::from_signer(IdentitySigningKey::P521(key), receive_hash))
            }
        };
        Ok((address, receive_hash))
    }
}

impl TransferPublic {
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.submit(self.action::<N>()?, "credits.aleo public transfer")
    }

    fn action<N: Network>(&self) -> Result<IntentAction<N>> {
        let recipient = parse_public_address(&self.recipient).context("Invalid recipient address")?;
        Ok(IntentAction::transfer_public(recipient, self.amount))
    }
}

fn parse_public_address<N: Network>(text: &str) -> Result<Identity<N>> {
    text.parse()
}

impl StakePublic {
    pub fn parse<N: Network>(self) -> Result<String> {
        let action = self.action.into_intent::<N>()?;
        self.options.submit(action, "credits.aleo public staking")
    }
}

impl StakeAction {
    fn into_intent<N: Network>(self) -> Result<IntentAction<N>> {
        Ok(match self {
            Self::BondValidator(BondValidatorArgs { withdrawal, amount, commission }) => {
                IntentAction::bond_validator(parse_public_address(&withdrawal)?, amount, commission)
            }
            Self::BondPublic(BondPublicArgs { validator, withdrawal, amount }) => {
                IntentAction::bond_public(parse_public_address(&validator)?, parse_public_address(&withdrawal)?, amount)
            }
            Self::UnbondPublic(UnbondPublicArgs { staker, amount }) => {
                IntentAction::unbond_public(parse_public_address(&staker)?, amount)
            }
            Self::ClaimUnbondPublic(ClaimUnbondPublicArgs { staker }) => {
                IntentAction::claim_unbond_public(parse_public_address(&staker)?)
            }
            Self::SetValidatorState(SetValidatorStateArgs { is_open, open, .. }) => {
                IntentAction::set_validator_state(is_open.unwrap_or(open))
            }
        })
    }
}

/// Returns the call of a `credits.aleo` function with the given inputs, in the order of the function.
pub(super) fn credits_call<N: Network>(function: SignedFunction, inputs: Vec<Literal<N>>) -> Result<SignedCall<N>> {
    let inputs = inputs.into_iter().map(Plaintext::from).collect();
    SignedCall::new(ProgramID::credits(), CREDITS_EDITION, Identifier::from_str(function.name())?, inputs)
}

pub(super) fn parse_address<N: Network>(address: &str, name: &str) -> Result<Literal<N>> {
    Ok(Literal::from(
        parse_public_address::<N>(address).with_context(|| format!("Failed to parse the {name} address"))?,
    ))
}

pub(super) fn ensure_call_is_valid<N: Network>(call: &SignedCall<N>, signer: &Identity<N>) -> Result<()> {
    let result = match N::ID {
        MainnetV0::ID => evaluate_call::<MainnetV0, AleoV0>(call, signer),
        TestnetV0::ID => evaluate_call::<TestnetV0, AleoTestnetV0>(call, signer),
        unknown_id => bail!("Unknown network ID ({unknown_id})"),
    };
    if let Err(error) = result {
        bail!("The network refuses this '{}' transaction from {signer}: {error}. Nothing was sent", call.function_name);
    }
    Ok(())
}

/// Evaluates the body of the function that `call`, a `SignedCall<N>`, names, for a call by `signer`,
/// a public account. The process holds `credits.aleo` at the edition that this version of snarkVM ships.
fn evaluate_call<N: Network, A: Aleo<Network = N>>(call: &dyn Any, signer: &dyn Any) -> Result<()> {
    let (Some(call), Some(signer)) = (call.downcast_ref::<SignedCall<N>>(), signer.downcast_ref::<Identity<N>>())
    else {
        bail!("The call and the signer are not of network {}", N::ID);
    };
    call.function()?;
    let process = Process::<N>::load()?;
    let stack = process.get_stack(call.program_id)?;
    let edition = *stack.program_edition();
    ensure!(
        call.edition == edition,
        "The call is for edition {} of '{}', which is at edition {edition}",
        call.edition,
        call.program_id
    );
    stack
        .evaluate_function_without_request::<A>(&call.function_name, Plaintext::from(*signer), &call.inputs)
        .map_err(|error| anyhow!("{error}"))?;
    Ok(())
}

/// Returns the microcredits that the call takes from the public balance of the signer, without the fee.
pub(super) fn debit_of<N: Network>(call: &SignedCall<N>) -> Result<u64> {
    // The position of the amount in the inputs of each function that debits the signer.
    let amount_index = match call.function()? {
        SignedFunction::BondValidator | SignedFunction::TransferPublic => 1,
        SignedFunction::BondPublic => 2,
        SignedFunction::UnbondPublic | SignedFunction::ClaimUnbondPublic | SignedFunction::SetValidatorState => {
            return Ok(0);
        }
    };
    match call.inputs.get(amount_index) {
        Some(Plaintext::Literal(Literal::U64(amount), _)) => Ok(**amount),
        _ => bail!("Input {amount_index} of '{}' is not an amount in microcredits", call.function_name),
    }
}

/// Fails unless the public balance of the signer covers the fee and `debit`, the microcredits that the
/// call takes. The network debits the fee before it runs the call, so the call cannot pay the fee.
pub(super) fn ensure_balance_covers(debit: u64, total_fee: u64, public_balance: u64) -> Result<()> {
    let required = debit.checked_add(total_fee).ok_or_else(|| anyhow!("The amount and the fee overflow"))?;
    ensure!(
        public_balance >= required,
        "The public balance of {public_balance} is insufficient to pay {debit} microcredits and a fee of {total_fee}"
    );
    Ok(())
}

impl SignedOptions {
    fn submit<N: Network>(&self, action: IntentAction<N>, operation: &str) -> Result<String> {
        let endpoint = endpoint_uri::<N>(&self.endpoint)?;
        self.submit_at(action, operation, &endpoint, None)
    }

    pub(super) fn submit_at<N: Network>(
        &self,
        action: IntentAction<N>,
        operation: &str,
        endpoint: &Uri,
        vote_height: Option<(u32, u32)>,
    ) -> Result<String> {
        let key = self.signing_key::<N>()?;
        let (signer, receive_hash) = self.details.identity(&key)?;
        let debit = match &action {
            IntentAction::Call(call) => {
                ensure_call_is_valid(call, &signer)?;
                debit_of(call)?
            }
            IntentAction::ProtocolVote(_) => 0,
        };
        let height = match vote_height {
            Some((tip, _)) => tip,
            None => fetch_height::<N>(endpoint)?,
        };
        if let IntentAction::Call(call) = &action {
            ensure_signed_executions_accepted(call, height)?;
        }
        ensure_identities_accepted(&action, &signer, height)?;
        let next_height = height.checked_add(1).context("No next block")?;
        let expires_at = match (self.expires_at, vote_height) {
            (Some(h), _) => h,
            (None, Some((_, expires))) => submission_expiry(height, self.expires_in, expires)?,
            (None, None) => height.checked_add(self.expires_in).context("Expiry exceeds u32")?,
        };
        let expires_at = vote_height.map_or(expires_at, |(_, expires)| expires.min(expires_at));
        ensure!(expires_at > next_height, "The expiry must be after candidate block {next_height}");

        let [genesis] = Developer::http_get_json::<N, [N::BlockHash; 1]>(endpoint, "blocks/hashes?start=0&end=1")?
            .context("The node did not return the genesis hash")?;
        let state_root = Developer::http_get_json::<N, Option<N::StateRoot>>(endpoint, &format!("stateRoot/{height}"))?
            .flatten()
            .context("The node did not return the state root at its latest height")?;
        let check_balance = self.store.is_none()
            || !matches!(&action, IntentAction::Call(call) if call.function()? == SignedFunction::TransferPublic);
        let transaction = sign_transaction(
            action,
            (genesis, state_root, expires_at),
            (key, signer, receive_hash),
            self.priority_fee,
            rand::rng().random(),
            &mut rand::rng(),
        )?;
        // Stored transfers can be prepared before funding. The VM checks the fee on admission.
        if check_balance {
            let balance = Developer::get_public_balance::<N>(endpoint, &Plaintext::from(signer))?.unwrap_or(0);
            ensure_balance_covers(debit, *transaction.fee_amount()?, balance)?;
        }

        Developer::handle_transaction(
            Some(endpoint),
            &self.broadcast,
            self.dry_run,
            &self.store,
            self.store_format,
            self.wait,
            self.timeout,
            transaction,
            operation.to_owned(),
        )
    }

    #[cfg(test)]
    fn build_transaction<N: Network, R: Rng + CryptoRng>(
        &self,
        action: IntentAction<N>,
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        rng: &mut R,
    ) -> Result<Transaction<N>> {
        let key = self.signing_key::<N>()?;
        let (signer, receive_hash) = self.details.identity(&key)?;
        sign_transaction(
            action,
            (genesis, state_root, expires_at),
            (key, signer, receive_hash),
            self.priority_fee,
            rng.random(),
            rng,
        )
    }
}

fn sign_transaction<N: Network, R: Rng + CryptoRng>(
    action: IntentAction<N>,
    (genesis, state_root, expires_at): (N::BlockHash, N::StateRoot, u32),
    (key, signer, receive_hash): (SigningKey<N>, Identity<N>, ReceiveHash),
    priority_fee: u64,
    salt: [u8; 32],
    rng: &mut R,
) -> Result<Transaction<N>> {
    let mut body =
        IntentBody { network: N::ID, genesis, state_root, expires_at, base_fee: 0, priority_fee, salt, signer, action };
    body.base_fee = body.minimum_base_fee_for(match &key {
        SigningKey::Legacy(_) => BuiltinScheme::Legacy,
        SigningKey::MlDsa65(_) => BuiltinScheme::MlDsa65,
        SigningKey::P521(_) => BuiltinScheme::P521,
    })?;
    let signed = match key {
        SigningKey::Legacy(key) => SignedIntent::sign_legacy(body, &key, rng)?,
        SigningKey::MlDsa65(key) => SignedIntent::sign_identity(body, IdentitySigningKey::MlDsa65(&key), receive_hash)?,
        SigningKey::P521(key) => SignedIntent::sign_identity(body, IdentitySigningKey::P521(&key), receive_hash)?,
    };
    Transaction::from_intent(signed)
}

/// Fails unless the block after the latest one, at `height`, accepts a signed execution of this call.
fn ensure_signed_executions_accepted<N: Network>(call: &SignedCall<N>, height: u32) -> Result<()> {
    let next_height = height.saturating_add(1);
    let version = N::CONSENSUS_VERSION(next_height)?;
    let accepted_from = call.function()?.consensus_version();
    ensure!(
        version >= accepted_from,
        "Signed executions are accepted from {}; block {next_height} is at {version:?}",
        activation::<N>(accepted_from)
    );
    Ok(())
}

/// Fails if the transaction has a short signer, input or voter, and the block after the latest one, at
/// `height`, does not accept short identities.
fn ensure_identities_accepted<N: Network>(action: &IntentAction<N>, signer: &Identity<N>, height: u32) -> Result<()> {
    let next_height = height.saturating_add(1);
    let contains_identity = matches!(signer, Identity::New(_))
        || match action {
            IntentAction::Call(call) => call.inputs.iter().any(Plaintext::contains_identity),
            IntentAction::ProtocolVote(vote) => vote.entries.iter().any(|(voter, _)| matches!(voter, Identity::New(_))),
        };
    ensure!(
        !contains_identity || N::identities_active(next_height),
        "The network does not accept short identities at block {next_height}. Use a legacy address"
    );
    Ok(())
}

#[cfg(test)]
impl<N: Network> From<SignedCall<N>> for IntentPayload<N> {
    fn from(call: SignedCall<N>) -> Self {
        Self(IntentAction::Call(call))
    }
}

#[cfg(test)]
pub(super) struct IntentPayload<N: Network>(IntentAction<N>);

#[cfg(test)]
impl<N: Network> From<BuiltinAction<N>> for IntentPayload<N> {
    fn from(BuiltinAction::ProtocolVote(vote): BuiltinAction<N>) -> Self {
        Self(IntentAction::ProtocolVote(vote))
    }
}

/// Builds and signs a signed transaction for the given payload, with the minimum base fee.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_transaction<N: Network, R: Rng + CryptoRng>(
    private_key: &PrivateKey<N>,
    payload: impl Into<IntentPayload<N>>,
    priority_fee: u64,
    genesis: N::BlockHash,
    state_root: N::StateRoot,
    expires_at: u32,
    salt: [u8; 32],
    rng: &mut R,
) -> Result<Transaction<N>> {
    let signer = Identity::Old(Address::try_from(private_key)?);
    sign_transaction(
        payload.into().0,
        (genesis, state_root, expires_at),
        (SigningKey::Legacy(*private_key), signer, ReceiveHash::ZERO_TAG),
        priority_fee,
        salt,
        rng,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{CLI, Command, DeveloperCommand};
    use snarkvm::{
        console::account::p521_builtin_public_key,
        prelude::{Field, FromBytes, TestnetV0, ToBytes},
    };
    use std::io::Write;

    #[test]
    fn public_tags_choose_distinct_signers() -> Result<()> {
        let key = tempfile::NamedTempFile::new()?;
        fs::write(key.path(), hex::encode([23; 32]))?;
        let path = key.path().to_string_lossy();
        let args = ["derive-public-address", "--scheme", "ml-dsa-65", "--private-key-file", &path];
        let derive = |extra: &[&str]| {
            DerivePublicAddress::try_parse_from(args.into_iter().chain(extra.iter().copied()))?.parse::<TestnetV0>()
        };
        let default = derive(&[])?;
        assert_eq!(default, derive(&["--public-tag", &"00".repeat(64)])?);
        assert_ne!(default, derive(&["--public-tag", &"01".repeat(64)])?);
        assert!(derive(&["--public-tag", "01"]).is_err());
        let digest = ReceiveHash::public_only([1; 64]);
        let hex_hash = hex::encode(digest.as_bytes());
        assert_eq!(derive(&["--public-tag", &"01".repeat(64)])?, derive(&["--receive-hash", &hex_hash])?);
        assert!(derive(&["--public-tag", &"01".repeat(64), "--receive-hash", &hex_hash]).is_err());
        assert!(derive(&["--receive-hash", "01"]).is_err());
        Ok(())
    }

    #[test]
    fn builds_all_public_transfer_directions() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut rand::rng();
        let legacy_key = PrivateKey::<N>::new(rng)?;
        let legacy_address = Address::try_from(&legacy_key)?;
        let ml_dsa_seed = [42; 32];
        let ml_dsa_key = MlDsa65SigningKey::from_seed(&ml_dsa_seed);
        let ml_dsa_address = ShortIdentity::from_ml_dsa_65_public_key(&ml_dsa_key.public_key())?;
        let mut p521_scalar = [0; 66];
        p521_scalar[65] = 1;
        let p521_key = P521SigningKey::from_slice(&p521_scalar)?;
        let p521_address = ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&p521_key))?;
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(42));
        let state_root = <N as Network>::StateRoot::from(Field::<N>::from_u64(43));

        for (scheme, secret, signer, recipient, recipient_text) in [
            (
                "legacy",
                Zeroizing::new(legacy_key.to_string()),
                Identity::Old(legacy_address),
                Identity::Old(legacy_address),
                legacy_address.to_string(),
            ),
            (
                "legacy",
                Zeroizing::new(legacy_key.to_string()),
                Identity::Old(legacy_address),
                Identity::New(ml_dsa_address),
                ml_dsa_address.to_string(),
            ),
            (
                "ml-dsa-65",
                Zeroizing::new(hex::encode(ml_dsa_seed)),
                Identity::New(ml_dsa_address),
                Identity::New(p521_address),
                p521_address.to_string(),
            ),
            (
                "p521",
                Zeroizing::new(hex::encode(p521_scalar)),
                Identity::New(p521_address),
                Identity::Old(legacy_address),
                legacy_address.to_string(),
            ),
        ] {
            let mut file = tempfile::NamedTempFile::new()?;
            writeln!(file, "{}", secret.as_str())?;
            let key_file = file.path().to_str().context("Expected a UTF-8 temporary path")?;
            let derivation = CLI::try_parse_from([
                "snarkos",
                "developer",
                "derive-public-address",
                "--network",
                "1",
                "--private-key-file",
                key_file,
                "--scheme",
                scheme,
            ])?;
            let signer_text = match signer {
                Identity::Old(address) => address.to_string(),
                Identity::New(address) => address.to_string(),
            };
            assert_eq!(derivation.command.parse()?, signer_text);

            let cli = CLI::try_parse_from([
                "snarkos",
                "developer",
                "transfer-public",
                "--network",
                "1",
                "--private-key-file",
                key_file,
                "--scheme",
                scheme,
                "--recipient",
                &recipient_text,
                "--amount",
                "1000000",
                "--priority-fee",
                "123",
                "--expires-at",
                "420",
                "--endpoint",
                "http://localhost:3030",
                "--broadcast",
                "--wait",
            ])?;
            let Command::Developer(developer) = cli.command else {
                anyhow::bail!("Expected a developer command");
            };
            let DeveloperCommand::TransferPublic(command) = developer.command else {
                anyhow::bail!("Expected a public transfer command");
            };
            assert_eq!(command.options.broadcast, Some(None));
            assert!(command.options.wait);
            let expires_at = command.options.expires_at.context("Expected an expiry block height")?;
            let transaction =
                command.options.build_transaction(command.action::<N>()?, genesis, state_root, expires_at, rng)?;
            assert!(transaction.is_signed_execution());
            let signed = transaction.signed_execution().context("Expected a signed transaction")?;
            signed.verify()?;
            assert_eq!(signed.body.header.signer, signer);
            assert_eq!(
                IntentAction::Call(signed.body.call.clone()),
                IntentAction::transfer_public(recipient, 1_000_000)
            );
            assert_eq!(signed.body.header.genesis, genesis);
            assert_eq!(signed.body.header.state_root, state_root);
            assert_eq!(signed.body.header.expires_at, 420);
            assert_eq!(signed.body.header.base_fee, signed.minimum_base_fee()?);
            assert_eq!(signed.body.header.priority_fee, 123);
            assert_eq!(Transaction::<N>::from_bytes_le(&transaction.to_bytes_le()?)?, transaction);
            assert_eq!(serde_json::from_str::<Transaction<N>>(&transaction.to_string())?, transaction);
        }
        Ok(())
    }

    #[test]
    fn legacy_staking_routes_by_staker_and_withdrawal_type() -> Result<()> {
        type N = TestnetV0;
        let owner = Address::<N>::try_from(&PrivateKey::new(&mut rand::rng())?)?;
        let validator =
            ShortIdentity::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[18; 32]).public_key())?;
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let cold =
            ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&P521SigningKey::from_slice(&scalar)?))?;
        for (text, withdrawal) in [
            (owner.to_string(), Identity::Old(owner)),
            (validator.to_string(), Identity::New(validator)),
            (cold.to_string(), Identity::New(cold)),
        ] {
            let bond = StakeAction::BondPublic(BondPublicArgs {
                validator: validator.to_string(),
                withdrawal: text,
                amount: 10_000_000_000,
            });
            assert_eq!(
                bond.into_intent::<N>()?,
                IntentAction::bond_public(Identity::New(validator), withdrawal, 10_000_000_000)
            );
        }
        {
            assert_eq!(
                StakeAction::UnbondPublic(UnbondPublicArgs { staker: owner.to_string(), amount: 1_000_000 })
                    .into_intent::<N>()?,
                IntentAction::unbond_public(Identity::Old(owner), 1_000_000)
            );
            assert_eq!(
                StakeAction::ClaimUnbondPublic(ClaimUnbondPublicArgs { staker: owner.to_string() })
                    .into_intent::<N>()?,
                IntentAction::claim_unbond_public(Identity::Old(owner))
            );
        }
        let mixed = StakeAction::BondPublic(BondPublicArgs {
            validator: validator.to_string(),
            withdrawal: owner.to_string(),
            amount: 10_000_000_000,
        });
        assert!(mixed.into_intent::<N>().is_ok());
        Ok(())
    }

    #[test]
    fn direct_staking_commands_and_expiry() -> Result<()> {
        let parse = |args: &[&str]| {
            CLI::try_parse_from(["snarkos", "developer"].into_iter().chain(args.iter().copied()).chain([
                "--private-key-file",
                "key",
                "--endpoint",
                "http://localhost:3030",
                "--dry-run",
            ]))
        };
        for args in [
            vec!["bond-validator", "--withdrawal", "address", "--amount", "1000000", "--commission", "1"],
            vec!["bond-public", "--validator", "address", "--withdrawal", "address", "--amount", "1000000"],
            vec!["unbond-public", "--staker", "address", "--amount", "1"],
            vec!["claim-unbond-public", "--staker", "address", "--expires-in", "2"],
            vec!["set-validator-state", "--open"],
            vec!["set-validator-state", "--closed"],
        ] {
            parse(&args)?;
        }
        assert!(parse(&["set-validator-state", "--open", "--closed"]).is_err());
        assert!(parse(&["set-validator-state", "--closed", "--expires-in", "1"]).is_err());
        assert!(parse(&["set-validator-state", "--closed", "--expires-at", "10", "--expires-in", "3"]).is_err());
        assert!(ensure_balance_covers(1_000_000, 3000, 1_002_999).is_err());
        ensure_balance_covers(1_000_000, 3000, 1_003_000)?;
        assert!(ensure_balance_covers(u64::MAX, 1, u64::MAX).is_err());
        let signer = Identity::<TestnetV0>::New(ShortIdentity::from_ml_dsa_65_public_key(
            &MlDsa65SigningKey::from_seed(&[17; 32]).public_key(),
        )?);
        let IntentAction::Call(call) = IntentAction::bond_public(signer, signer, 1_000_000) else {
            bail!("Expected public call")
        };
        assert_eq!(debit_of(&call)?, 1_000_000);
        assert!(ensure_call_is_valid(&call, &signer).is_err());
        let IntentAction::Call(call) = IntentAction::set_validator_state(true) else { bail!("Expected public call") };
        ensure_call_is_valid(&call, &signer)?;
        Ok(())
    }

    #[test]
    fn builds_typed_staking_subcommands() -> Result<()> {
        type N = TestnetV0;
        let seed = [42; 32];
        let validator_key = MlDsa65SigningKey::from_seed(&seed);
        let validator = ShortIdentity::from_ml_dsa_65_public_key(&validator_key.public_key())?;
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let p521_key = P521SigningKey::from_slice(&scalar)?;
        let staker = ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&p521_key))?;
        let signer_text = staker.to_string();
        let validator_text = validator.to_string();
        let mut ml_dsa_file = tempfile::NamedTempFile::new()?;
        let mut p521_file = tempfile::NamedTempFile::new()?;
        writeln!(ml_dsa_file, "{}", hex::encode(seed))?;
        writeln!(p521_file, "{}", hex::encode(scalar))?;
        let ml_dsa_path = ml_dsa_file.path().to_str().context("Expected a UTF-8 temporary path")?;
        let p521_path = p521_file.path().to_str().context("Expected a UTF-8 temporary path")?;
        let genesis = <N as Network>::BlockHash::from(Field::<N>::from_u64(42));
        let state_root = <N as Network>::StateRoot::from(Field::<N>::from_u64(43));
        let cases = [
            (
                "ml-dsa-65",
                ml_dsa_path,
                validator,
                vec!["bond-validator", "--withdrawal", &signer_text, "--amount", "100000000", "--commission", "7"],
                IntentAction::bond_validator(Identity::New(staker), 100_000_000, 7),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["bond-validator", "--withdrawal", &validator_text, "--amount", "100000000", "--commission", "3"],
                IntentAction::bond_validator(Identity::New(validator), 100_000_000, 3),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec![
                    "bond-public",
                    "--validator",
                    &validator_text,
                    "--withdrawal",
                    &signer_text,
                    "--amount",
                    "100000000",
                ],
                IntentAction::bond_public(Identity::New(validator), Identity::New(staker), 100_000_000),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["unbond-public", "--staker", &signer_text, "--amount", "100000000"],
                IntentAction::unbond_public(Identity::New(staker), 100_000_000),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["claim-unbond-public", "--staker", &signer_text],
                IntentAction::claim_unbond_public(Identity::New(staker)),
            ),
            (
                "p521",
                p521_path,
                staker,
                vec!["set-validator-state", "--is-open", "false"],
                IntentAction::set_validator_state(false),
            ),
        ];
        let arguments = |scheme, path| {
            [
                "snarkos",
                "developer",
                "stake-public",
                "--network",
                "1",
                "--endpoint",
                "http://localhost:3030",
                "--scheme",
                scheme,
                "--private-key-file",
                path,
                "--broadcast",
                "--wait",
                "--timeout",
                "180",
            ]
        };
        for (scheme, path, signer, args, expected_action) in cases {
            let cli = CLI::try_parse_from(arguments(scheme, path).into_iter().chain(args))?;
            let Command::Developer(developer) = cli.command else { anyhow::bail!("Expected a developer command") };
            let DeveloperCommand::StakePublic(command) = developer.command else {
                anyhow::bail!("Expected a staking command")
            };
            assert_eq!(command.options.broadcast, Some(None));
            assert!(command.options.wait);
            assert_eq!(command.options.timeout, 180);
            let tx = command.options.build_transaction::<N, _>(
                command.action.into_intent()?,
                genesis,
                state_root,
                420,
                &mut rand::rng(),
            )?;
            assert!(tx.is_signed_execution());
            let signed = tx.signed_execution().context("Expected a signed transaction")?;
            assert_eq!(signed.body.header.signer, Identity::New(signer));
            assert_eq!(IntentAction::Call(signed.body.call.clone()), expected_action);
            assert_eq!(signed.body.header.base_fee, signed.minimum_base_fee()?);
            signed.verify()?;
            assert_eq!(Transaction::<N>::from_bytes_le(&tx.to_bytes_le()?)?, tx);
            assert_eq!(serde_json::from_str::<Transaction<N>>(&tx.to_string())?, tx);
        }
        for args in
            [vec!["claim-unbond-public", "--staker", &signer_text, "--amount", "1"], vec!["set-validator-state"]]
        {
            assert!(CLI::try_parse_from(arguments("p521", p521_path).into_iter().chain(args)).is_err());
        }
        CLI::try_parse_from(arguments("p521", p521_path).into_iter().take_while(|arg| *arg != "--wait").chain([
            "claim-unbond-public",
            "--staker",
            &signer_text,
        ]))?;
        Ok(())
    }
}

#[cfg(test)]
mod legacy_tests {
    use super::*;
    use snarkvm::{
        ledger::block::{ConfirmedTransaction, SIGNED_EXECUTION_CONSENSUS_VERSION},
        prelude::{Field, FromBytes, MainnetV0, TestRng, ToBytes, U64, Uniform},
        synthesizer::program::FinalizeOperation,
    };

    type CurrentNetwork = MainnetV0;

    /// The inputs, the ID and the wire bytes of snarkVM's test vector
    /// `ledger/block/tests/fixtures/signed_transfer_public_v1.json`.
    const SIGNER_KEY_SEED: u64 = 3;
    const SIGNATURE_RNG_SEED: u64 = 1097622895;
    const RECIPIENT: &str = "aleo15l76x7yla35rx7hmj89dse3t8e5at0j56f8cxmun9qyd5cqvqvzs7r96lc";
    const AMOUNT: u64 = 100_000_000;
    const PRIORITY_FEE: u64 = 7;
    const BASE_FEE: u64 = 3_021;
    const EXPIRES_AT: u32 = 420;
    const TRANSACTION_ID: &str = "at1r25hg4h882xuy6gkznz6reycnadh6jfetxf6g962vkauwnz47s8s9hlxwp";
    const WIRE_HEX: &str = "01041aa97456e73a8dc2691614c5a1e4989f5b7d49395993a4174a65bbc74c55f40f0100000100000000000000000000000000000000000000000000000000000000000000076372656469747304616c656f00000f7472616e736665725f7075626c696302000000a7fda3789fec68337afb91cad8662b3e69d5be54d24f836f932808da600c0305000c0000e1f50500000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0200000000000000000000000000000000000000000000000000000000000000a4010000aa0a000000000000070000000000000000dde8930c41b61c7c010bf37c24af9b3c25acb86f1d24aae6ede2a691e97d520200dde8930c41b61c7c010bf37c24af9b3c25acb86f1d24aae6ede2a691e97d5202cb64465b7314f637958f39424325e7ec1e6e0c42f7c380f0855cafc80ae63f00c8028b37ed5ee7f534f7431c2ae244de80804f7aedc5015024374ff9040ea402249e2bdf76894c1d1c08e234b2ae811a0f4d1cd9e248d3740f769805b1828f009c6086985865ff21d74e338de2d33f1d25b7fc04b6e7afc734352d3cbdc92b00";

    /// Returns the call that transfers `amount` microcredits to `recipient`.
    fn transfer_call(recipient: Address<CurrentNetwork>, amount: u64) -> SignedCall<CurrentNetwork> {
        let inputs = vec![Literal::from(recipient), Literal::U64(U64::new(amount))];
        credits_call(SignedFunction::TransferPublic, inputs).unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The salt of the test vector: the bytes `0..32`.
    fn vector_salt() -> [u8; 32] {
        std::array::from_fn(|index| index as u8)
    }

    /// The ARC-53 vector keeps its original wire bytes and ID. A new call uses the active address price.
    #[test]
    fn test_build_matches_the_vm_test_vector() {
        let private_key = PrivateKey::<CurrentNetwork>::try_from(Field::from_u64(SIGNER_KEY_SEED)).unwrap();
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let genesis = Field::<CurrentNetwork>::from_u64(1).into();
        let state_root = Field::<CurrentNetwork>::from_u64(2).into();

        let transaction = build_transaction::<CurrentNetwork, _>(
            &private_key,
            transfer_call(recipient, AMOUNT),
            PRIORITY_FEE,
            genesis,
            state_root,
            EXPIRES_AT,
            vector_salt(),
            &mut TestRng::from_seed(SIGNATURE_RNG_SEED),
        )
        .unwrap();
        let signed = transaction.signed_execution().unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.body.header.signer, Address::try_from(&private_key).unwrap().into());
        assert_eq!(signed.body.call, transfer_call(recipient, AMOUNT));
        assert_eq!(signed.body.header.base_fee, BASE_FEE);
        assert_eq!(signed.body.header.base_fee, signed.body.minimum_base_fee().unwrap());
        assert_eq!(*transaction.fee_amount().unwrap(), BASE_FEE + PRIORITY_FEE);
        let reference = Transaction::<CurrentNetwork>::from_bytes_le(&hex::decode(WIRE_HEX).unwrap()).unwrap();
        assert_eq!(reference.id().to_string(), TRANSACTION_ID);
        let mut original = reference.signed_execution().unwrap().body.clone();
        assert_eq!(original.header.base_fee, 2_730);
        original.header.base_fee = BASE_FEE;
        assert_eq!(signed.body, original);
        let wire = transaction.to_bytes_le().unwrap();
        assert_eq!(wire.len(), 425);
        assert_eq!(hex(&reference.to_bytes_le().unwrap()), WIRE_HEX);
        assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).unwrap(), transaction);
        assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&transaction.to_string()).unwrap(), transaction);

        // A changed byte of the body or of the signature does not parse into a valid transaction.
        for index in [40, wire.len() - 1] {
            let mut tampered = wire.clone();
            tampered[index] ^= 1;
            if let Ok(transaction) = Transaction::<CurrentNetwork>::from_bytes_le(&tampered) {
                assert!(transaction.signed_execution().unwrap().verify().is_err());
            }
        }
    }

    /// The balance check counts the amount of the transfer and the fee.
    #[test]
    fn test_the_balance_covers_the_amount_and_the_fee() {
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let transfer = transfer_call(recipient, AMOUNT);
        assert_eq!(debit_of(&transfer).unwrap(), AMOUNT);
        ensure_balance_covers(AMOUNT, BASE_FEE, AMOUNT + BASE_FEE).unwrap();
        let error = ensure_balance_covers(AMOUNT, BASE_FEE, AMOUNT + BASE_FEE - 1).unwrap_err().to_string();
        assert!(error.contains("insufficient to pay 100000000 microcredits and a fee of 3021"), "{error}");
        // No address is refused as the recipient, the signer included.
        let key = PrivateKey::<CurrentNetwork>::try_from(Field::from_u64(SIGNER_KEY_SEED)).unwrap();
        ensure_call_is_valid(&transfer, &Address::try_from(&key).unwrap().into()).unwrap();
        ensure_call_is_valid(&transfer, &recipient.into()).unwrap();
    }

    /// The salt sets a transfer's ID, and the signing randomness does not: a fresh salt gives each
    /// transfer an ID of its own.
    #[test]
    fn test_the_salt_sets_the_id() {
        let rng = &mut TestRng::default();
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let mut build = |salt: [u8; 32]| {
            build_transaction::<CurrentNetwork, _>(
                &private_key,
                transfer_call(recipient, AMOUNT),
                0,
                Field::<CurrentNetwork>::from_u64(1).into(),
                Field::<CurrentNetwork>::from_u64(2).into(),
                EXPIRES_AT,
                salt,
                rng,
            )
            .unwrap()
        };
        let (first, second, other) = (build([1; 32]), build([1; 32]), build([2; 32]));
        assert_ne!(first, second);
        assert_eq!(first.id(), second.id());
        assert_ne!(first.id(), other.id());
    }

    /// With `--wait`, the command succeeds on an accepted transfer and fails on a rejected one, which pays
    /// only its fee. Both come back under the ID the command printed.
    #[test]
    fn test_wait_tells_an_accepted_transfer_from_a_rejected_one() {
        let rng = &mut TestRng::default();
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let genesis = Field::<CurrentNetwork>::from_u64(1).into();
        let state_root = Field::<CurrentNetwork>::from_u64(2).into();
        let transaction = build_transaction::<CurrentNetwork, _>(
            &private_key,
            transfer_call(recipient, AMOUNT),
            0,
            genesis,
            state_root,
            1,
            [0; 32],
            rng,
        )
        .unwrap();
        let id = transaction.id();
        let mut operation =
            || FinalizeOperation::UpdateKeyValue(Uniform::rand(rng), Uniform::rand(rng), Uniform::rand(rng));
        // Read each confirmed transaction from its JSON, as the command reads the node's response.
        let from_response = |confirmed: ConfirmedTransaction<CurrentNetwork>| {
            serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&serde_json::to_string(&confirmed).unwrap())
                .unwrap()
        };

        let operations = vec![operation(), operation(), operation()];
        let accepted =
            from_response(ConfirmedTransaction::accepted_signed_execution(0, transaction.clone(), operations).unwrap());
        assert_eq!(accepted.id(), id);
        Developer::ensure_accepted(&accepted, &id).unwrap();

        let rejected =
            from_response(ConfirmedTransaction::rejected_signed_execution(0, transaction, vec![operation()]).unwrap());
        assert_eq!(rejected.id(), id);
        let error = Developer::ensure_accepted(&rejected, &id).unwrap_err();
        assert_eq!(error.to_string(), format!("❌ Signed execution {id} was rejected, and only its fee was paid"));
    }

    #[test]
    fn test_parse_commands() {
        use crate::commands::{CLI, Command, DeveloperCommand};
        let parse = |args: &[&str]| CLI::try_parse_from([&["snarkos", "developer", "transfer-public"], args].concat());
        let cli = parse(&[
            "--recipient",
            RECIPIENT,
            "--amount",
            "1000000",
            "--private-key-file",
            "key",
            "--endpoint",
            "http://localhost:3030",
            "--broadcast",
            "--wait",
        ])
        .unwrap();
        let Command::Developer(developer) = cli.command else { panic!("expected a developer command") };
        let DeveloperCommand::TransferPublic(command) = developer.command else { panic!("expected transfer-public") };
        assert_eq!(command.recipient, RECIPIENT);
        let options = &command.options;
        assert_eq!(
            (command.amount, options.priority_fee, options.expires_in),
            (1_000_000, 0, DEFAULT_TRANSACTION_EXPIRES_IN)
        );
        assert_eq!(options.private_key_file.as_deref(), Some("key"));
        assert_eq!(options.broadcast, Some(None));
        assert!(options.wait);
        assert_eq!(
            command.action::<CurrentNetwork>().unwrap(),
            IntentAction::Call(transfer_call(Address::from_str(RECIPIENT).unwrap(), 1_000_000))
        );
        // A key and a mode are required, and exclusive.
        assert!(parse(&["--recipient", RECIPIENT, "--amount", "1", "--dry-run"]).is_err());
        assert!(parse(&["--recipient", RECIPIENT, "--amount", "1", "--private-key-file", "key"]).is_err());
        assert!(
            parse(&[
                "--recipient",
                RECIPIENT,
                "--amount",
                "1",
                "--private-key-file",
                "key",
                "--dry-run",
                "--broadcast"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--recipient",
                RECIPIENT,
                "--amount",
                "1",
                "--private-key-file",
                "key",
                "--dry-run",
                "--dev-key",
                "0"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--recipient",
                RECIPIENT,
                "--amount",
                "1",
                "--private-key-file",
                "key",
                "--dry-run",
                "--expires-in",
                "10",
                "--priority-fee",
                "5"
            ])
            .is_ok()
        );
    }

    /// Before `V25`, the command refuses to build a transaction the network would refuse.
    #[test]
    fn test_signed_executions_refused_before_v25() {
        assert_eq!(SIGNED_EXECUTION_CONSENSUS_VERSION, snarkvm::prelude::ConsensusVersion::V25);
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let transfer = transfer_call(recipient, 1);
        assert_eq!(transfer.function().unwrap().consensus_version(), SIGNED_EXECUTION_CONSENSUS_VERSION);
        let v25_height = <CurrentNetwork as Network>::CONSENSUS_HEIGHT(SIGNED_EXECUTION_CONSENSUS_VERSION).unwrap();
        let error = ensure_signed_executions_accepted(&transfer, 0).unwrap_err();
        assert!(error.to_string().contains("accepted from V25"), "{error}");
        match v25_height {
            u32::MAX => assert!(error.to_string().contains("once it is scheduled"), "{error}"),
            activation => {
                assert!(ensure_signed_executions_accepted(&transfer, activation - 2).is_err());
                assert!(ensure_signed_executions_accepted(&transfer, activation - 1).is_ok());
                assert!(ensure_signed_executions_accepted(&transfer, activation).is_ok());
            }
        }
    }
    /// Before short identities are active, the command refuses a short signer and a short recipient, and it accepts
    /// legacy addresses.
    #[test]
    fn test_short_identities_refused_before_activation() {
        let legacy = Identity::<CurrentNetwork>::Old(Address::from_str(RECIPIENT).unwrap());
        let key = MlDsa65SigningKey::from_seed(&[7; 32]);
        let short = Identity::New(ShortIdentity::from_ml_dsa_65_public_key(&key.public_key()).unwrap());
        let to_legacy = IntentAction::transfer_public(legacy, 1);
        let to_short = IntentAction::transfer_public(short, 1);

        assert!(ensure_identities_accepted(&to_legacy, &legacy, 0).is_ok());
        for (action, signer) in [(&to_short, &legacy), (&to_legacy, &short)] {
            let error = ensure_identities_accepted(action, signer, 0).unwrap_err().to_string();
            assert!(error.contains("does not accept short identities"), "{error}");
        }
        // The check is for the block after the latest one.
        if let Some(active) = (2..100).find(|height| CurrentNetwork::identities_active(*height)) {
            assert!(ensure_identities_accepted(&to_short, &legacy, active - 2).is_err());
            assert!(ensure_identities_accepted(&to_short, &legacy, active - 1).is_ok());
        }
    }
}
