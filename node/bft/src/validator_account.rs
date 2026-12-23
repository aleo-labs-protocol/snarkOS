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

use snarkos_account::Account;
use snarkvm::console::{
    account::{ValidatorIdentity, ValidatorSigningKey},
    network::Network,
    prelude::{Result, ensure},
};

use std::sync::Arc;

/// The local transport account and the key that speaks for the validator in consensus.
pub struct ValidatorAccount<N: Network> {
    transport: Account<N>,
    signer: Arc<ValidatorSigningKey<N>>,
    identity: ValidatorIdentity<N>,
}

impl<N: Network> From<Account<N>> for ValidatorAccount<N> {
    fn from(transport: Account<N>) -> Self {
        let address = transport.address();
        let signer = Arc::new(ValidatorSigningKey::Legacy(*transport.private_key()));
        Self { transport, signer, identity: ValidatorIdentity::Legacy(address) }
    }
}

impl<N: Network> ValidatorAccount<N> {
    /// Pairs a node transport account with a transparent validator key.
    pub fn new_transparent(transport: Account<N>, signer: ValidatorSigningKey<N>) -> Result<Self> {
        ensure!(N::identities_active(u32::MAX), "Transparent validator keys require a scheduled V25 on {}", N::NAME);
        let identity = signer.identity()?;
        ensure!(matches!(identity, ValidatorIdentity::Transparent(_)), "Expected a transparent validator key");
        Ok(Self { transport, signer: Arc::new(signer), identity })
    }

    /// Returns the node account used by the router and for transport authentication.
    pub const fn transport(&self) -> &Account<N> {
        &self.transport
    }

    pub fn signer(&self) -> Arc<ValidatorSigningKey<N>> {
        self.signer.clone()
    }

    /// Returns the public identity used for committee membership.
    pub const fn identity(&self) -> &ValidatorIdentity<N> {
        &self.identity
    }

    pub(crate) const fn address(&self) -> ValidatorIdentity<N> {
        self.identity
    }

    pub(crate) const fn is_transparent(&self) -> bool {
        matches!(self.identity, ValidatorIdentity::Transparent(_))
    }
}
