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

//! The node's account as the transport's identity.

use snarkos_account::Account;
use snarkos_node_transport::Identity;
use snarkvm::prelude::{Address, FromBytes, Network, Signature, ToBytes};

/// Signs the hellos of links with the node's account, and verifies those of its peers.
pub struct AccountIdentity<N: Network>(Account<N>);

impl<N: Network> AccountIdentity<N> {
    /// The identity of the node with `account`.
    pub fn new(account: Account<N>) -> Self {
        Self(account)
    }
}

impl<N: Network> Identity for AccountIdentity<N> {
    type Address = Address<N>;

    const ADDRESS_BYTES: usize = 32;
    const SIGNATURE_BYTES: usize = 128;

    fn address(&self) -> Address<N> {
        self.0.address()
    }

    /// Returns no bytes if the account cannot sign. No hello goes out then: its encoder asserts the
    /// length of the signature, so the blocking thread that signs panics and the setup fails.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.0.sign_bytes(message, &mut rand::rng());
        signature.and_then(|signature| signature.to_bytes_le()).unwrap_or_default()
    }

    fn verify(address: &Address<N>, message: &[u8], signature: &[u8]) -> bool {
        // The decoder reads a prefix: only the exact length is a signature.
        signature.len() == Self::SIGNATURE_BYTES
            && Signature::<N>::from_bytes_le(signature).is_ok_and(|signature| signature.verify_bytes(address, message))
    }

    fn address_bytes(address: &Address<N>) -> Vec<u8> {
        address.to_bytes_le().unwrap_or_default()
    }

    fn address_from_bytes(bytes: &[u8]) -> Option<Address<N>> {
        if bytes.len() != Self::ADDRESS_BYTES {
            return None;
        }
        Address::from_bytes_le(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use snarkvm::{
        prelude::{MainnetV0, SizeInBytes, TestRng},
        utilities::Uniform,
    };

    type CurrentNetwork = MainnetV0;
    type CurrentIdentity = AccountIdentity<CurrentNetwork>;

    fn identity(rng: &mut TestRng) -> CurrentIdentity {
        AccountIdentity::new(Account::new(rng).unwrap())
    }

    #[test]
    fn lengths_are_those_of_the_encodings() {
        assert_eq!(Address::<CurrentNetwork>::size_in_bytes(), CurrentIdentity::ADDRESS_BYTES);
        assert_eq!(Signature::<CurrentNetwork>::size_in_bytes(), CurrentIdentity::SIGNATURE_BYTES);
        assert_eq!(CurrentIdentity::ADDRESS_BYTES, 32);
        assert_eq!(CurrentIdentity::SIGNATURE_BYTES, 128);

        let identity = identity(&mut TestRng::default());
        assert_eq!(CurrentIdentity::address_bytes(&identity.address()).len(), 32);
        assert_eq!(identity.sign(b"a hello").len(), 128);
    }

    #[test]
    fn a_signature_verifies_for_its_address_and_message_only() {
        let rng = &mut TestRng::default();
        let (identity, other) = (identity(rng), identity(rng));
        let signature = identity.sign(b"a hello");

        assert!(CurrentIdentity::verify(&identity.address(), b"a hello", &signature));
        assert!(!CurrentIdentity::verify(&other.address(), b"a hello", &signature));
        assert!(!CurrentIdentity::verify(&identity.address(), b"another hello", &signature));
    }

    #[test]
    fn bytes_that_are_not_a_signature_do_not_verify() {
        let rng = &mut TestRng::default();
        let identity = identity(rng);
        let address = identity.address();
        let signature = identity.sign(b"a hello");

        let garbage: Vec<u8> = (0..128).map(|_| u8::rand(rng)).collect();
        assert!(!CurrentIdentity::verify(&address, b"a hello", &garbage));
        assert!(!CurrentIdentity::verify(&address, b"a hello", &[0xff; 128]));
        assert!(!CurrentIdentity::verify(&address, b"a hello", &[]));
        assert!(!CurrentIdentity::verify(&address, b"a hello", &signature[..127]));
        // A signature with a byte after it is not one.
        let longer = [signature.as_slice(), &[0]].concat();
        assert!(!CurrentIdentity::verify(&address, b"a hello", &longer));
    }

    #[test]
    fn an_address_survives_its_encoding() {
        let identity = identity(&mut TestRng::default());
        let bytes = CurrentIdentity::address_bytes(&identity.address());

        assert_eq!(CurrentIdentity::address_from_bytes(&bytes), Some(identity.address()));
        assert_eq!(CurrentIdentity::address_from_bytes(&bytes[..31]), None);
        assert_eq!(CurrentIdentity::address_from_bytes(&[bytes.as_slice(), &[0]].concat()), None);
        assert_eq!(CurrentIdentity::address_from_bytes(&[0xff; 32]), None);
    }
}
