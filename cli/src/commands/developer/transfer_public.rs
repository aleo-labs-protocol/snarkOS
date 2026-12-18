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
    deployment_freeze::{activation, endpoint_uri, fetch_height},
};
use crate::{
    commands::StoreFormat,
    helpers::{args::parse_private_key, dev::get_development_key},
};

use snarkvm::{
    console::network::Network,
    ledger::block::{Block, BuiltinAction, BuiltinBody, SignedBuiltin, Transaction},
    prelude::{Address, PrivateKey},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, builder::NonEmptyStringValueParser};
use colored::Colorize;
use rand::{CryptoRng, Rng, RngExt};
use std::str::FromStr;
use ureq::http::Uri;
use zeroize::Zeroize;

/// The default number of blocks, from the latest block, before the transaction expires (about 15 minutes).
const DEFAULT_EXPIRES_IN: u32 = 300;
/// The smallest expiry of a built-in transaction, in blocks from the latest block (`--expires-in`, and
/// `--transaction-expires-in` of a vote submission): the transaction can enter the block after the latest
/// one only if it expires later than that block.
pub(super) const MIN_TRANSACTION_EXPIRES_IN: u32 = 2;

/// Transfers public credits with a built-in transaction, which the network checks natively: one account
/// signature, no proof.
#[derive(Debug, Parser)]
pub struct TransferPublic {
    /// The recipient address.
    #[clap(long)]
    recipient: String,
    /// The number of microcredits to transfer.
    #[clap(long)]
    amount: u64,
    #[clap(flatten)]
    options: BuiltinOptions,
}

impl TransferPublic {
    /// Returns the built-in action of the command.
    fn action<N: Network>(&self) -> Result<BuiltinAction<N>> {
        let recipient = parse_address::<N>(&self.recipient, "recipient")?;
        Ok(BuiltinAction::TransferPublic { recipient, amount: self.amount })
    }

    /// Builds, and broadcasts or prints, a built-in `transfer_public` transaction.
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.send(self.action::<N>()?)
    }
}

/// The key, fee, expiry and broadcast options of each command that sends a built-in transaction.
#[derive(Debug, Args)]
#[command(
    group(clap::ArgGroup::new("mode").required(true).multiple(false)),
    group(clap::ArgGroup::new("key").required(true).multiple(false))
)]
pub(super) struct BuiltinOptions {
    /// The number of blocks, from the latest block, after which the transaction can no longer be included.
    #[clap(long, default_value_t = DEFAULT_EXPIRES_IN)]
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

impl Drop for BuiltinOptions {
    /// Zeroize the private key when the options go out of scope.
    fn drop(&mut self) {
        if let Some(mut pk) = self.private_key.take() {
            pk.zeroize()
        }
    }
}

impl BuiltinOptions {
    /// Returns the key that signs the transaction. Unlike [`parse_private_key`], this prints no key.
    pub(super) fn private_key<N: Network>(&self) -> Result<PrivateKey<N>> {
        match self.dev_key {
            Some(index) => get_development_key(index),
            None => parse_private_key::<N>(self.private_key.clone(), self.private_key_file.clone(), None),
        }
    }

    /// Builds and signs a built-in transaction for `action` with the minimum base fee, and stores,
    /// prints or broadcasts it. The action is one that mirrors the `credits.aleo` function of its name.
    ///
    /// The command refuses an action that the network refuses for this signer whatever the ledger
    /// state is. It does so before it queries the node.
    pub(super) fn send<N: Network>(&self, action: BuiltinAction<N>) -> Result<String> {
        ensure!(
            self.expires_in >= MIN_TRANSACTION_EXPIRES_IN,
            "--expires-in must be at least {MIN_TRANSACTION_EXPIRES_IN} blocks"
        );
        let endpoint = endpoint_uri::<N>(&self.endpoint)?;
        let private_key = self.private_key::<N>()?;
        let operation = format!("credits.aleo/{}", action.function_name());
        ensure_action_is_valid(&action, &Address::try_from(&private_key)?)?;

        // Read the latest height.
        let height = fetch_height::<N>(&endpoint)?;
        ensure_builtins_accepted(&action, height)?;
        let expires_at = height.checked_add(self.expires_in).ok_or_else(|| anyhow!("--expires-in is too large"))?;

        println!("📦 Creating built-in transaction for '{}'...\n", operation.bold());
        self.sign_and_send(&endpoint, &private_key, action, expires_at, operation)
    }

    /// Builds and signs a built-in transaction for `action` with the minimum base fee, for the genesis hash
    /// and the latest global state root of the node at `endpoint`. Checks that the public balance of the
    /// signer covers the fee and what the action takes. Then stores, prints or broadcasts the transaction
    /// as `operation`.
    pub(super) fn sign_and_send<N: Network>(
        &self,
        endpoint: &Uri,
        private_key: &PrivateKey<N>,
        action: BuiltinAction<N>,
        expires_at: u32,
        operation: String,
    ) -> Result<String> {
        let genesis = fetch_genesis_hash::<N>(endpoint)?;
        let state_root = Developer::http_get_json::<N, N::StateRoot>(endpoint, "stateRoot/latest")?
            .ok_or_else(|| anyhow!("The node returned 404 for the latest state root"))?;
        let signer = Address::try_from(private_key)?;
        let debit = debit_of(&action);
        let transaction = build_transaction::<N, _>(
            private_key,
            action,
            self.priority_fee,
            genesis,
            state_root,
            expires_at,
            rand::rng().random(),
            &mut rand::rng(),
        )?;

        // Check that the public balance covers the fee and what the action takes.
        let public_balance = Developer::get_public_balance::<N>(endpoint, &signer)
            .with_context(|| "Failed to check for sufficient funds to send transaction")?
            .ok_or_else(|| {
                anyhow!(
                    "No public balance found for sending account `{}`. It may not exist.",
                    signer.to_string().bold()
                )
            })?;
        let total_fee = *transaction.fee_amount()?;
        ensure_balance_covers(debit, total_fee, public_balance)?;

        println!(
            "✅ Created built-in transaction {} (fee {total_fee} microcredits, valid before block {expires_at})",
            transaction.id()
        );
        Developer::handle_transaction(
            Some(endpoint),
            &self.broadcast,
            self.dry_run,
            &self.store,
            self.store_format,
            self.wait,
            self.timeout,
            transaction,
            operation,
        )
    }
}

/// Parses an address argument. `name` is the name of the argument, for the error.
pub(super) fn parse_address<N: Network>(address: &str, name: &str) -> Result<Address<N>> {
    Address::<N>::from_str(address).with_context(|| format!("Failed to parse the {name} address"))
}

/// Fails if the network refuses the action for this signer whatever the ledger state is. These are the
/// checks of `BuiltinAction::validate`, which the node makes before it admits the transaction.
pub(super) fn ensure_action_is_valid<N: Network>(action: &BuiltinAction<N>, signer: &Address<N>) -> Result<()> {
    if let Err(error) = action.validate(signer) {
        bail!(
            "The network refuses this '{}' transaction from {signer}: {error}. Nothing was sent",
            action.function_name()
        );
    }
    Ok(())
}

/// Returns the microcredits that the action takes from the public balance of the signer, without the fee.
pub(super) const fn debit_of<N: Network>(action: &BuiltinAction<N>) -> u64 {
    match action {
        BuiltinAction::BondValidator { amount, .. }
        | BuiltinAction::BondPublic { amount, .. }
        | BuiltinAction::TransferPublic { amount, .. } => *amount,
        BuiltinAction::UnbondPublic { .. }
        | BuiltinAction::ClaimUnbondPublic { .. }
        | BuiltinAction::SetValidatorState { .. }
        | BuiltinAction::ProtocolVote(..) => 0,
    }
}

/// Fails unless the public balance of the signer covers the fee and `debit`, the microcredits that the
/// action takes. The network debits the fee before it runs the action, so the action cannot pay the fee.
pub(super) fn ensure_balance_covers(debit: u64, total_fee: u64, public_balance: u64) -> Result<()> {
    let required = debit.checked_add(total_fee).ok_or_else(|| anyhow!("The amount and the fee overflow"))?;
    ensure!(
        public_balance >= required,
        "The public balance of {public_balance} is insufficient to pay {debit} microcredits and a fee of {total_fee}"
    );
    Ok(())
}

/// Builds and signs a built-in transaction for the given action, with the minimum base fee.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_transaction<N: Network, R: Rng + CryptoRng>(
    private_key: &PrivateKey<N>,
    action: BuiltinAction<N>,
    priority_fee: u64,
    genesis: N::BlockHash,
    state_root: N::StateRoot,
    expires_at: u32,
    salt: [u8; 32],
    rng: &mut R,
) -> Result<Transaction<N>> {
    let body =
        BuiltinBody::new(genesis, state_root, expires_at, priority_fee, salt, Address::try_from(private_key)?, action)?;
    Transaction::from_builtin(SignedBuiltin::sign_legacy(body, private_key, rng)?)
}

fn fetch_genesis_hash<N: Network>(endpoint: &Uri) -> Result<N::BlockHash> {
    Developer::http_get_json::<N, Block<N>>(endpoint, "block/0")?
        .map(|genesis| genesis.hash())
        .ok_or_else(|| anyhow!("The node did not return the genesis block"))
}

/// Fails unless the block after the latest one, at `height`, accepts a built-in transaction with this action.
fn ensure_builtins_accepted<N: Network>(action: &BuiltinAction<N>, height: u32) -> Result<()> {
    let next_height = height.saturating_add(1);
    let version = N::CONSENSUS_VERSION(next_height)?;
    ensure!(
        version >= action.consensus_version(),
        "Built-in transactions are accepted from {}; block {next_height} is at {version:?}",
        activation::<N>(action.consensus_version())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::{
        ledger::block::{BUILTIN_CONSENSUS_VERSION, ConfirmedTransaction},
        prelude::{Field, FromBytes, MainnetV0, TestRng, ToBytes, Uniform},
        synthesizer::program::FinalizeOperation,
    };

    type CurrentNetwork = MainnetV0;

    /// The inputs, the ID and the wire bytes of snarkVM's test vector
    /// `ledger/block/tests/fixtures/builtin_transfer_public_v1.json`.
    const SIGNER_KEY_SEED: u64 = 3;
    const SIGNATURE_RNG_SEED: u64 = 1097622895;
    const RECIPIENT: &str = "aleo15l76x7yla35rx7hmj89dse3t8e5at0j56f8cxmun9qyd5cqvqvzs7r96lc";
    const AMOUNT: u64 = 100_000_000;
    const PRIORITY_FEE: u64 = 7;
    const BASE_FEE: u64 = 2_694;
    const EXPIRES_AT: u32 = 420;
    const TRANSACTION_ID: &str = "at19l5ln8u58fjqmewpgfjashgdxp75jqrmwpdejhfya7x377q8hqpqdz3rj8";
    const WIRE_HEX: &str = "01032fe9f99f943a640de5c14265d85d0d307d49007b705b995d24ef8d1f7807b80201000001000000000000000000000000000000000000000000000000000000000000000b00a7fda3789fec68337afb91cad8662b3e69d5be54d24f836f932808da600c030500e1f50500000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0200000000000000000000000000000000000000000000000000000000000000a4010000860a000000000000070000000000000000dde8930c41b61c7c010bf37c24af9b3c25acb86f1d24aae6ede2a691e97d520200dde8930c41b61c7c010bf37c24af9b3c25acb86f1d24aae6ede2a691e97d52026b9a34bb7241578344ed7679675fca3f775a3c4ae3d2f34588636026e795bd015702fe29e0d992b9820a21353331c826ff7c87309581a61b814db9e0fc74a103249e2bdf76894c1d1c08e234b2ae811a0f4d1cd9e248d3740f769805b1828f009c6086985865ff21d74e338de2d33f1d25b7fc04b6e7afc734352d3cbdc92b00";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The salt of the test vector: the bytes `0..32`.
    fn vector_salt() -> [u8; 32] {
        std::array::from_fn(|index| index as u8)
    }

    /// The command builds the transaction of snarkVM's test vector from the vector's inputs: the same ID
    /// and the same bytes. The transaction verifies, and survives its byte and JSON forms.
    #[test]
    fn test_build_matches_the_vm_test_vector() {
        let private_key = PrivateKey::<CurrentNetwork>::try_from(Field::from_u64(SIGNER_KEY_SEED)).unwrap();
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let genesis = Field::<CurrentNetwork>::from_u64(1).into();
        let state_root = Field::<CurrentNetwork>::from_u64(2).into();

        let transaction = build_transaction::<CurrentNetwork, _>(
            &private_key,
            BuiltinAction::TransferPublic { recipient, amount: AMOUNT },
            PRIORITY_FEE,
            genesis,
            state_root,
            EXPIRES_AT,
            vector_salt(),
            &mut TestRng::from_seed(SIGNATURE_RNG_SEED),
        )
        .unwrap();
        let signed = transaction.builtin().unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.body.signer, Address::try_from(&private_key).unwrap());
        assert_eq!(signed.body.action, BuiltinAction::TransferPublic { recipient, amount: AMOUNT });
        assert_eq!(signed.body.base_fee, BASE_FEE);
        assert_eq!(signed.body.base_fee, signed.body.minimum_base_fee().unwrap());
        assert_eq!(*transaction.fee_amount().unwrap(), BASE_FEE + PRIORITY_FEE);
        assert_eq!(transaction.id().to_string(), TRANSACTION_ID);
        let wire = transaction.to_bytes_le().unwrap();
        assert_eq!(wire.len(), 389);
        assert_eq!(hex(&wire), WIRE_HEX);
        assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).unwrap(), transaction);
        assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&transaction.to_string()).unwrap(), transaction);

        // A changed byte of the body or of the signature does not parse into a valid transaction.
        for index in [40, wire.len() - 1] {
            let mut tampered = wire.clone();
            tampered[index] ^= 1;
            if let Ok(transaction) = Transaction::<CurrentNetwork>::from_bytes_le(&tampered) {
                assert!(transaction.builtin().unwrap().verify().is_err());
            }
        }
    }

    /// The balance check counts the amount of the transfer and the fee.
    #[test]
    fn test_the_balance_covers_the_amount_and_the_fee() {
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let transfer = BuiltinAction::<CurrentNetwork>::TransferPublic { recipient, amount: AMOUNT };
        assert_eq!(debit_of(&transfer), AMOUNT);
        ensure_balance_covers(AMOUNT, BASE_FEE, AMOUNT + BASE_FEE).unwrap();
        let error = ensure_balance_covers(AMOUNT, BASE_FEE, AMOUNT + BASE_FEE - 1).unwrap_err().to_string();
        assert!(error.contains("insufficient to pay 100000000 microcredits and a fee of 2694"), "{error}");
        // No address is refused as the recipient, the signer included.
        let key = PrivateKey::<CurrentNetwork>::try_from(Field::from_u64(SIGNER_KEY_SEED)).unwrap();
        ensure_action_is_valid(&transfer, &Address::try_from(&key).unwrap()).unwrap();
        ensure_action_is_valid(&transfer, &recipient).unwrap();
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
                BuiltinAction::TransferPublic { recipient, amount: AMOUNT },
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
            BuiltinAction::TransferPublic { recipient, amount: AMOUNT },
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
            from_response(ConfirmedTransaction::accepted_builtin(0, transaction.clone(), operations).unwrap());
        assert_eq!(accepted.id(), id);
        Developer::ensure_accepted(&accepted, &id).unwrap();

        let rejected =
            from_response(ConfirmedTransaction::rejected_builtin(0, transaction, vec![operation()]).unwrap());
        assert_eq!(rejected.id(), id);
        let error = Developer::ensure_accepted(&rejected, &id).unwrap_err();
        assert_eq!(error.to_string(), format!("❌ Built-in transaction {id} was rejected, and only its fee was paid"));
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
        assert_eq!((command.amount, options.priority_fee, options.expires_in), (1_000_000, 0, DEFAULT_EXPIRES_IN));
        assert_eq!(options.private_key_file.as_deref(), Some("key"));
        assert_eq!(options.broadcast, Some(None));
        assert!(options.wait);
        assert_eq!(command.action::<CurrentNetwork>().unwrap(), BuiltinAction::TransferPublic {
            recipient: Address::from_str(RECIPIENT).unwrap(),
            amount: 1_000_000
        });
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
    fn test_builtins_refused_before_v25() {
        assert_eq!(BUILTIN_CONSENSUS_VERSION, snarkvm::prelude::ConsensusVersion::V25);
        let recipient = Address::from_str(RECIPIENT).unwrap();
        let transfer = BuiltinAction::<CurrentNetwork>::TransferPublic { recipient, amount: 1 };
        assert_eq!(transfer.consensus_version(), BUILTIN_CONSENSUS_VERSION);
        let v25_height = <CurrentNetwork as Network>::CONSENSUS_HEIGHT(BUILTIN_CONSENSUS_VERSION).unwrap();
        let error = ensure_builtins_accepted(&transfer, 0).unwrap_err();
        assert!(error.to_string().contains("accepted from V25"), "{error}");
        match v25_height {
            u32::MAX => assert!(error.to_string().contains("once it is scheduled"), "{error}"),
            activation => {
                assert!(ensure_builtins_accepted(&transfer, activation - 2).is_err());
                assert!(ensure_builtins_accepted(&transfer, activation - 1).is_ok());
                assert!(ensure_builtins_accepted(&transfer, activation).is_ok());
            }
        }
    }
}
