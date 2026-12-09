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

use crate::helpers::dev::get_development_key;

use snarkvm::{
    console::{
        account::{Address, PrivateKey},
        network::Network,
    },
    ledger::narwhal::{ValidatorKeyRegistry, ValidatorSigningKey},
};

use anyhow::{Context, Result, ensure};
use clap::{ArgGroup, Parser};
use std::{path::PathBuf, str::FromStr};

/// Prints the validator key registry for the given validators: each validator's address and the
/// post-quantum verifying key of the batch signing key that its private key derives.
///
/// The output is the registry file that `snarkos start --validator-pq-keys` reads. It holds no secret.
#[derive(Debug, Parser)]
#[command(group(ArgGroup::new("keys").required(true).multiple(false)))]
pub struct ValidatorKeys {
    /// The private key of one validator.
    #[clap(long, group = "keys")]
    private_key: Option<String>,
    /// A file of validator private keys, one per line. Blank lines and lines that start with `#` are skipped.
    #[clap(long, group = "keys")]
    private_key_file: Option<PathBuf>,
    /// The number of development validators, whose keys `snarkos start --dev` derives.
    #[clap(long, group = "keys")]
    dev_num_validators: Option<u16>,
    /// Write the registry to this file instead of printing it.
    #[clap(long)]
    output: Option<PathBuf>,
}

impl ValidatorKeys {
    /// Returns the registry, or a message that names the file it was written to.
    pub fn parse<N: Network>(self) -> Result<String> {
        let private_keys = match (&self.private_key, &self.private_key_file, self.dev_num_validators) {
            (Some(private_key), _, _) => vec![PrivateKey::<N>::from_str(private_key.trim())?],
            (_, Some(path), _) => std::fs::read_to_string(path)
                .with_context(|| format!("Failed to read '{}'", path.display()))?
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(PrivateKey::<N>::from_str)
                .collect::<Result<Vec<_>>>()?,
            (_, _, Some(num_validators)) => {
                (0..num_validators).map(get_development_key::<N>).collect::<Result<Vec<_>>>()?
            }
            (None, None, None) => unreachable!("clap requires one of the key arguments"),
        };
        ensure!(!private_keys.is_empty(), "No validator private keys were given");

        let entries = private_keys
            .iter()
            .map(|private_key| {
                Ok((Address::try_from(private_key)?, ValidatorSigningKey::from_private_key(private_key)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let registry = ValidatorKeyRegistry::<N>::to_json(
            entries.iter().map(|(address, signing_key)| (*address, signing_key.verifying_key())),
        )?;

        match self.output {
            Some(path) => {
                std::fs::write(&path, &registry).with_context(|| format!("Failed to write '{}'", path.display()))?;
                Ok(format!("Wrote the keys of {} validators to '{}'", entries.len(), path.display()))
            }
            None => Ok(registry),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm::prelude::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_dev_registry_matches_the_dev_keys() {
        let command = ValidatorKeys::try_parse_from(["validator-keys", "--dev-num-validators", "4"]).unwrap();
        let json = command.parse::<CurrentNetwork>().unwrap();
        let entries = ValidatorKeyRegistry::<CurrentNetwork>::parse_json(&json).unwrap();
        assert_eq!(entries.len(), 4);
        for (index, (address, verifying_key)) in entries.iter().enumerate() {
            let private_key = get_development_key::<CurrentNetwork>(index as u16).unwrap();
            assert_eq!(*address, Address::try_from(&private_key).unwrap());
            assert_eq!(verifying_key, ValidatorSigningKey::from_private_key(&private_key).unwrap().verifying_key());
        }
        assert!(!json.contains(&get_development_key::<CurrentNetwork>(0).unwrap().to_string()));
    }

    #[test]
    fn test_one_key_at_a_time() {
        assert!(ValidatorKeys::try_parse_from(["validator-keys"]).is_err());
        assert!(
            ValidatorKeys::try_parse_from(["validator-keys", "--dev-num-validators", "4", "--private-key", "x"])
                .is_err()
        );
    }
}
