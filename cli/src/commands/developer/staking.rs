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

//! The commands that send a staking proof-less execution. A proof-less execution carries one account
//! signature and no proof. For each of these, the network runs the finalize of the `credits.aleo`
//! function of the same name, with the signer in the place of the caller.

use super::transfer_public::{ProoflessOptions, credits_call, parse_address};

use snarkvm::{
    console::network::Network,
    ledger::block::{ProoflessCall, ProoflessFunction},
    prelude::{Boolean, Literal, U8, U64},
};

use anyhow::Result;
use clap::Parser;

/// Bonds public credits of the signer to the signer as a validator, with a proof-less execution: one
/// account signature, no proof. The network runs the finalize of `credits.aleo/bond_validator`.
#[derive(Debug, Parser)]
pub struct BondValidator {
    /// The withdrawal address of the validator. It must not be the address of the signer.
    #[clap(long)]
    withdrawal: String,
    /// The number of microcredits to bond. At least 1,000,000.
    #[clap(long)]
    amount: u64,
    /// The commission of the validator, in percent: 0 to 100.
    #[clap(long)]
    commission: u8,
    #[clap(flatten)]
    options: ProoflessOptions,
}

impl BondValidator {
    /// Returns the call of the command.
    fn call<N: Network>(&self) -> Result<ProoflessCall<N>> {
        let withdrawal = parse_address::<N>(&self.withdrawal, "withdrawal")?;
        let inputs = vec![
            Literal::Address(withdrawal),
            Literal::U64(U64::new(self.amount)),
            Literal::U8(U8::new(self.commission)),
        ];
        credits_call(ProoflessFunction::BondValidator, inputs)
    }

    /// Builds, and broadcasts or prints, a proof-less execution of `bond_validator`.
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.send(self.call::<N>()?)
    }
}

/// Bonds public credits of the signer to a validator, with a proof-less execution: one account signature,
/// no proof. The network runs the finalize of `credits.aleo/bond_public`.
#[derive(Debug, Parser)]
pub struct BondPublic {
    /// The address of the validator to bond to. It must not be the address of the signer.
    #[clap(long)]
    validator: String,
    /// The withdrawal address of the signer.
    #[clap(long)]
    withdrawal: String,
    /// The number of microcredits to bond. At least 1,000,000.
    #[clap(long)]
    amount: u64,
    #[clap(flatten)]
    options: ProoflessOptions,
}

impl BondPublic {
    /// Returns the call of the command.
    fn call<N: Network>(&self) -> Result<ProoflessCall<N>> {
        let validator = parse_address::<N>(&self.validator, "validator")?;
        let withdrawal = parse_address::<N>(&self.withdrawal, "withdrawal")?;
        let inputs =
            vec![Literal::Address(validator), Literal::Address(withdrawal), Literal::U64(U64::new(self.amount))];
        credits_call(ProoflessFunction::BondPublic, inputs)
    }

    /// Builds, and broadcasts or prints, a proof-less execution of `bond_public`.
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.send(self.call::<N>()?)
    }
}

/// Unbonds credits of a staker, with a proof-less execution: one account signature, no proof. The signer
/// is the withdrawal address of the staker, or of the validator of the staker. The network runs the
/// finalize of `credits.aleo/unbond_public`.
#[derive(Debug, Parser)]
pub struct UnbondPublic {
    /// The address of the staker whose credits are unbonded.
    #[clap(long)]
    staker: String,
    /// The number of microcredits to unbond.
    #[clap(long)]
    amount: u64,
    #[clap(flatten)]
    options: ProoflessOptions,
}

impl UnbondPublic {
    /// Returns the call of the command.
    fn call<N: Network>(&self) -> Result<ProoflessCall<N>> {
        let staker = parse_address::<N>(&self.staker, "staker")?;
        credits_call(ProoflessFunction::UnbondPublic, vec![
            Literal::Address(staker),
            Literal::U64(U64::new(self.amount)),
        ])
    }

    /// Builds, and broadcasts or prints, a proof-less execution of `unbond_public`.
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.send(self.call::<N>()?)
    }
}

/// Moves the unbonded credits of a staker to the withdrawal address of the staker, with a proof-less
/// execution: one account signature, no proof. The signer pays the fee, and can be any account. The
/// network runs the finalize of `credits.aleo/claim_unbond_public`.
#[derive(Debug, Parser)]
pub struct ClaimUnbondPublic {
    /// The address of the staker whose unbonded credits are claimed.
    #[clap(long)]
    staker: String,
    #[clap(flatten)]
    options: ProoflessOptions,
}

impl ClaimUnbondPublic {
    /// Returns the call of the command.
    fn call<N: Network>(&self) -> Result<ProoflessCall<N>> {
        let staker = parse_address::<N>(&self.staker, "staker")?;
        credits_call(ProoflessFunction::ClaimUnbondPublic, vec![Literal::Address(staker)])
    }

    /// Builds, and broadcasts or prints, a proof-less execution of `claim_unbond_public`.
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.send(self.call::<N>()?)
    }
}

/// Opens the signer, a validator, to new stakers, or closes it, with a proof-less execution: one account
/// signature, no proof. The network runs the finalize of `credits.aleo/set_validator_state`.
#[derive(Debug, Parser)]
#[command(group(clap::ArgGroup::new("state").required(true).multiple(false)))]
pub struct SetValidatorState {
    /// Open the validator to new stakers.
    #[clap(long, group = "state")]
    open: bool,
    /// Close the validator to new stakers.
    #[clap(long, group = "state")]
    closed: bool,
    #[clap(flatten)]
    options: ProoflessOptions,
}

impl SetValidatorState {
    /// Returns the call of the command.
    fn call<N: Network>(&self) -> Result<ProoflessCall<N>> {
        // The `state` group holds exactly one of `--open` and `--closed`.
        let is_open = self.open && !self.closed;
        credits_call(ProoflessFunction::SetValidatorState, vec![Literal::Boolean(Boolean::new(is_open))])
    }

    /// Builds, and broadcasts or prints, a proof-less execution of `set_validator_state`.
    pub fn parse<N: Network>(self) -> Result<String> {
        self.options.send(self.call::<N>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Developer,
            transfer_public::{build_transaction, debit_of, ensure_balance_covers, ensure_call_is_valid},
        },
        *,
    };
    use crate::commands::{CLI, Command, DeveloperCommand};

    use snarkvm::{
        ledger::block::{ConfirmedTransaction, Transaction},
        prelude::{Address, Field, FromBytes, MainnetV0, PrivateKey, TestRng, ToBytes, Uniform},
        synthesizer::program::FinalizeOperation,
    };

    type CurrentNetwork = MainnetV0;

    /// The priority fee of the sample transactions.
    const PRIORITY_FEE: u64 = 7;

    /// Parses `snarkos developer <args>`, with a key file and `--dry-run`.
    fn parse(args: &[&str]) -> Result<CLI, clap::Error> {
        CLI::try_parse_from([&["snarkos", "developer"], args, &["--private-key-file", "key", "--dry-run"]].concat())
    }

    /// Returns the call of a parsed staking command.
    fn call_of(cli: CLI) -> ProoflessCall<CurrentNetwork> {
        let Command::Developer(developer) = cli.command else { panic!("expected a developer command") };
        match developer.command {
            DeveloperCommand::BondValidator(command) => command.call().unwrap(),
            DeveloperCommand::BondPublic(command) => command.call().unwrap(),
            DeveloperCommand::UnbondPublic(command) => command.call().unwrap(),
            DeveloperCommand::ClaimUnbondPublic(command) => command.call().unwrap(),
            DeveloperCommand::SetValidatorState(command) => command.call().unwrap(),
            _ => panic!("expected a staking command"),
        }
    }

    /// Builds and signs the transaction of a call, with fixed chain inputs.
    fn build(
        key: &PrivateKey<CurrentNetwork>,
        call: ProoflessCall<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<Transaction<CurrentNetwork>> {
        let genesis = Field::<CurrentNetwork>::from_u64(1).into();
        let state_root = Field::<CurrentNetwork>::from_u64(2).into();
        build_transaction::<CurrentNetwork, _>(key, call, PRIORITY_FEE, genesis, state_root, 420, [9; 32], rng)
    }

    /// Samples the key of a signer, and two other addresses.
    fn sample_accounts(
        rng: &mut TestRng,
    ) -> (PrivateKey<CurrentNetwork>, Address<CurrentNetwork>, Address<CurrentNetwork>, Address<CurrentNetwork>) {
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        (key, Address::try_from(&key).unwrap(), Uniform::rand(rng), Uniform::rand(rng))
    }

    /// Returns one valid command line for each staking command, with the call that it gives, the size
    /// of its transaction in bytes, and the number of finalize operations of an accepted transaction.
    #[allow(clippy::type_complexity)]
    fn sample_commands(
        first: Address<CurrentNetwork>,
        second: Address<CurrentNetwork>,
    ) -> Vec<(Vec<String>, ProoflessCall<CurrentNetwork>, usize, usize)> {
        let call = |function, inputs| credits_call::<CurrentNetwork>(function, inputs).unwrap();
        let (address, amount) = (Literal::Address, |amount| Literal::U64(U64::new(amount)));
        let is_open = |is_open| vec![Literal::Boolean(Boolean::new(is_open))];
        let args = |args: &[&str]| args.iter().map(ToString::to_string).collect::<Vec<_>>();
        let (first_string, second_string) = (first.to_string(), second.to_string());
        vec![
            (
                args(&["bond-validator", "--withdrawal", &first_string, "--amount", "1000000", "--commission", "100"]),
                call(ProoflessFunction::BondValidator, vec![
                    address(first),
                    amount(1_000_000),
                    Literal::U8(U8::new(100)),
                ]),
                428,
                5,
            ),
            (
                args(&[
                    "bond-public",
                    "--validator",
                    &first_string,
                    "--withdrawal",
                    &second_string,
                    "--amount",
                    "5000000",
                ]),
                call(ProoflessFunction::BondPublic, vec![address(first), address(second), amount(5_000_000)]),
                456,
                4,
            ),
            (
                args(&["unbond-public", "--staker", &first_string, "--amount", "3"]),
                call(ProoflessFunction::UnbondPublic, vec![address(first), amount(3)]),
                423,
                4,
            ),
            (
                args(&["claim-unbond-public", "--staker", &second_string]),
                call(ProoflessFunction::ClaimUnbondPublic, vec![address(second)]),
                418,
                3,
            ),
            (
                args(&["set-validator-state", "--open"]),
                call(ProoflessFunction::SetValidatorState, is_open(true)),
                387,
                2,
            ),
            (
                args(&["set-validator-state", "--closed"]),
                call(ProoflessFunction::SetValidatorState, is_open(false)),
                387,
                2,
            ),
        ]
    }

    /// Each command gives the call of the function of its name with the arguments given. The transaction of
    /// that call verifies, has the size and the minimum base fee that snarkVM gives the call, and survives
    /// its byte and JSON forms.
    #[test]
    fn test_each_command_builds_a_transaction_of_its_call() {
        let rng = &mut TestRng::default();
        let (key, signer, first, second) = sample_accounts(rng);
        let commands = sample_commands(first, second);
        let names: Vec<_> = commands.iter().map(|(_, call, ..)| call.function_name.to_string()).collect();
        assert_eq!(names, [
            "bond_validator",
            "bond_public",
            "unbond_public",
            "claim_unbond_public",
            "set_validator_state",
            "set_validator_state"
        ]);
        // The minimum base fee of each command: 1,000, the size, and the compute charge of the function.
        let fees = [7_371, 6_667, 12_668, 3_338, 2_246, 2_246];
        assert_eq!(commands.len(), fees.len());
        for ((args, expected, size, _), fee) in commands.into_iter().zip(fees) {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            let call = call_of(parse(&args).unwrap());
            assert_eq!(call, expected, "{args:?}");
            // The command name is the function name.
            assert_eq!(args[0].replace('-', "_"), call.function_name.to_string());
            ensure_call_is_valid(&call, &signer).unwrap();

            let transaction = build(&key, call, rng).unwrap();
            let signed = transaction.proofless_execution().unwrap();
            signed.verify().unwrap();
            assert_eq!((&signed.body.header.signer, &signed.body.call), (&signer.into(), &expected), "{args:?}");
            assert_eq!(signed.body.header.base_fee, signed.body.minimum_base_fee().unwrap());
            assert_eq!(signed.body.header.base_fee, fee, "{args:?}");
            assert_eq!(fee, 1_000 + size as u64 + expected.function().unwrap().compute_charge(), "{args:?}");
            assert_eq!(*transaction.fee_amount().unwrap(), signed.body.header.base_fee + PRIORITY_FEE);
            let wire = transaction.to_bytes_le().unwrap();
            assert_eq!((&wire[..2], wire.len()), (&[1u8, 4][..], size), "{args:?}");
            assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).unwrap(), transaction);
            assert_eq!(
                serde_json::from_str::<Transaction<CurrentNetwork>>(&transaction.to_string()).unwrap(),
                transaction
            );
            // A changed byte of the signature does not verify.
            let mut tampered = wire.clone();
            *tampered.last_mut().unwrap() ^= 1;
            if let Ok(transaction) = Transaction::<CurrentNetwork>::from_bytes_le(&tampered) {
                assert!(transaction.proofless_execution().unwrap().verify().is_err());
            }
        }
    }

    /// A command refuses a call that the network refuses for the signer whatever the ledger state is: one
    /// whose inputs the body of the function refuses. It queries no node first: nothing listens at the
    /// endpoint. A call that the body accepts goes on to the node, and the command fails there.
    #[test]
    fn test_stateless_violations_are_refused_before_the_node_is_queried() {
        let rng = &mut TestRng::default();
        let (key, signer, first, second) = sample_accounts(rng);
        let (key_string, signer_string) = (key.to_string(), signer.to_string());
        let (first_string, second_string) = (first.to_string(), second.to_string());
        let run = |args: &[&str]| {
            let options = ["--private-key", key_string.as_str(), "--endpoint", "http://127.0.0.1:1", "--broadcast"];
            let cli = CLI::try_parse_from([&["snarkos", "developer"], args, &options[..]].concat()).unwrap();
            format!("{:#}", cli.command.parse().unwrap_err())
        };

        let violations: [(&[&str], &str); 5] = [
            (
                &["bond-validator", "--withdrawal", &signer_string, "--amount", "1000000", "--commission", "5"],
                "Instruction (assert.neq self.signer r0;) at index 0 failed",
            ),
            (
                &["bond-validator", "--withdrawal", &first_string, "--amount", "999999", "--commission", "5"],
                "Instruction (assert.eq r3 true;) at index 2 failed",
            ),
            (
                &["bond-validator", "--withdrawal", &first_string, "--amount", "1000000", "--commission", "101"],
                "Instruction (assert.neq r4 true;) at index 4 failed",
            ),
            (
                &["bond-public", "--validator", &first_string, "--withdrawal", &second_string, "--amount", "999999"],
                "Instruction (assert.eq r3 true;) at index 1 failed",
            ),
            (
                &["bond-public", "--validator", &signer_string, "--withdrawal", &second_string, "--amount", "1000000"],
                "Instruction (assert.neq self.caller r0;) at index 2 failed",
            ),
        ];
        for (args, reason) in violations {
            let error = run(args);
            let function = args[0].replace('-', "_");
            assert!(
                error.contains(&format!("The network refuses this '{function}' transaction from {signer}: ")),
                "{args:?}: {error}"
            );
            assert!(error.contains(reason) && error.contains(". Nothing was sent"), "{args:?}: {error}");
            // The signing code does not evaluate the body: it signs the same call.
            build(&key, call_of(parse(args).unwrap()), rng).unwrap();
        }

        // A call that the body accepts goes on to the node.
        for (args, call, ..) in sample_commands(first, second) {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            let error = run(&args);
            assert!(!error.contains("The network refuses"), "{args:?}: {error}");
            assert!(error.contains("http://127.0.0.1:1/v2/mainnet/block/height/latest"), "{args:?}: {error}");
            ensure_call_is_valid(&call, &signer).unwrap();
        }
        // An address that does not parse is refused by name.
        let error = run(&["claim-unbond-public", "--staker", "aleo1staker"]);
        assert!(error.contains("Failed to parse the staker address"), "{error}");
    }

    #[test]
    fn test_parse_commands() {
        let rng = &mut TestRng::default();
        let (_, _, first, second) = sample_accounts(rng);
        for (args, ..) in sample_commands(first, second) {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            assert!(parse(&args).is_ok(), "{args:?}");
            // A key and a mode are required.
            assert!(CLI::try_parse_from([&["snarkos", "developer"], &args[..]].concat()).is_err(), "{args:?}");
            // Each argument of the command is required.
            if args.len() > 2 {
                assert!(parse(&args[..args.len() - 2]).is_err(), "{args:?}");
            }
            // The options of `transfer-public` apply.
            assert!(parse(&[&args[..], &["--priority-fee", "5", "--expires-in", "10"]].concat()).is_ok(), "{args:?}");
        }
        // The state of a validator is open or closed, and one of the two is required.
        assert!(parse(&["set-validator-state"]).is_err());
        assert!(parse(&["set-validator-state", "--open", "--closed"]).is_err());
        // The commission is a percentage in a byte.
        assert!(
            parse(&["bond-validator", "--withdrawal", "aleo1", "--amount", "1000000", "--commission", "256"]).is_err()
        );

        let cli = CLI::try_parse_from([
            "snarkos",
            "developer",
            "unbond-public",
            "--staker",
            "aleo1staker",
            "--amount",
            "9",
            "--dev-key",
            "0",
            "--endpoint",
            "http://localhost:3030",
            "--broadcast",
            "--wait",
        ])
        .unwrap();
        let Command::Developer(developer) = cli.command else { panic!("expected a developer command") };
        let DeveloperCommand::UnbondPublic(command) = developer.command else { panic!("expected unbond-public") };
        assert_eq!((command.staker.as_str(), command.amount), ("aleo1staker", 9));
        assert_eq!((command.options.dev_key, command.options.broadcast.clone()), (Some(0), Some(None)));
        assert!(command.options.wait);
    }

    /// The help of each command says that it sends a proof-less execution with one signature and no proof,
    /// and names the `credits.aleo` function whose finalize the network runs.
    #[test]
    fn test_help_names_the_function() {
        use clap::CommandFactory;
        let mut cli = CLI::command();
        let developer = cli.find_subcommand_mut("developer").unwrap();
        for name in ["bond-validator", "bond-public", "unbond-public", "claim-unbond-public", "set-validator-state"] {
            let help = developer.find_subcommand_mut(name).unwrap().render_long_help().to_string();
            // The help is wrapped, so compare with single spaces.
            let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(help.contains("with a proof-less execution: one signature, no proof"), "{help}");
            let function = name.replace('-', "_");
            assert!(help.contains(&format!("Runs the finalize of `credits.aleo/{function}`")), "{help}");
        }
    }

    /// The balance check counts what the call takes from the public balance of the signer. A bond takes
    /// its amount. The other staking calls take nothing, and the signer still needs the fee: the
    /// credits that a claim moves cannot pay the fee of the claim.
    #[test]
    fn test_the_balance_covers_the_bond_and_the_fee() {
        let rng = &mut TestRng::default();
        let (_, _, first, second) = sample_accounts(rng);
        let debits: Vec<_> =
            sample_commands(first, second).iter().map(|(_, call, ..)| debit_of(call).unwrap()).collect();
        assert_eq!(debits, [1_000_000, 5_000_000, 0, 0, 0, 0]);

        let fee = 1_390;
        ensure_balance_covers(1_000_000, fee, 1_000_000 + fee).unwrap();
        let error = ensure_balance_covers(1_000_000, fee, 1_000_000 + fee - 1).unwrap_err().to_string();
        assert!(error.contains("insufficient to pay 1000000 microcredits and a fee of 1390"), "{error}");
        ensure_balance_covers(0, fee, fee).unwrap();
        assert!(ensure_balance_covers(0, fee, fee - 1).is_err());
        assert!(ensure_balance_covers(u64::MAX, fee, u64::MAX).is_err());
    }

    /// With `--wait`, each command succeeds on an accepted transaction and fails on a rejected one, which
    /// pays only its fee. Both come back under the ID the command printed.
    #[test]
    fn test_wait_tells_an_accepted_transaction_from_a_rejected_one() {
        let rng = &mut TestRng::default();
        let (key, _, first, second) = sample_accounts(rng);
        for (_, call, _, num_operations) in sample_commands(first, second) {
            let transaction = build(&key, call, rng).unwrap();
            let id = transaction.id();
            let mut operation =
                || FinalizeOperation::UpdateKeyValue(Uniform::rand(rng), Uniform::rand(rng), Uniform::rand(rng));
            // Read each confirmed transaction from its JSON, as the command reads the node's response.
            let from_response = |confirmed: ConfirmedTransaction<CurrentNetwork>| {
                serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(
                    &serde_json::to_string(&confirmed).unwrap(),
                )
                .unwrap()
            };

            let operations = (0..num_operations).map(|_| operation()).collect();
            let accepted = from_response(
                ConfirmedTransaction::accepted_proofless_execution(0, transaction.clone(), operations).unwrap(),
            );
            assert_eq!(accepted.id(), id);
            Developer::ensure_accepted(&accepted, &id).unwrap();

            let rejected = from_response(
                ConfirmedTransaction::rejected_proofless_execution(0, transaction, vec![operation()]).unwrap(),
            );
            assert_eq!(rejected.id(), id);
            let error = Developer::ensure_accepted(&rejected, &id).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("❌ Proof-less execution {id} was rejected, and only its fee was paid")
            );
        }
    }
}
