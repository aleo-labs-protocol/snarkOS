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

//! What a node gives the transport: its identity, and its admission of peers.

use std::{
    fmt::Debug,
    net::{IpAddr, SocketAddr},
};

/// Signs and verifies hellos. The node implements it with its account.
pub trait Identity: Send + Sync + 'static {
    /// The peer identity a hello proves. Its `==`, `clone` and drop run under a lock of the links:
    /// keep them cheap.
    type Address: Clone + Eq + Debug + Send + Sync + 'static;
    /// The exact length of an encoded address.
    const ADDRESS_BYTES: usize;
    /// The exact length of a signature.
    const SIGNATURE_BYTES: usize;
    /// This node's address.
    fn address(&self) -> Self::Address;
    /// Signs `message`. May be slow; it is called on a blocking thread.
    fn sign(&self, message: &[u8]) -> Vec<u8>;
    /// Whether `signature` is `address`'s signature of `message`. Called on a blocking thread.
    fn verify(address: &Self::Address, message: &[u8], signature: &[u8]) -> bool;
    /// Encodes an address in `ADDRESS_BYTES` bytes.
    fn address_bytes(address: &Self::Address) -> Vec<u8>;
    /// Decodes an address; `None` if the bytes are not one.
    fn address_from_bytes(bytes: &[u8]) -> Option<Self::Address>;
}

/// Decides whether a link is admitted.
pub trait Admission<I: Identity>: Send + Sync + 'static {
    /// Asked with the source IP of an inbound connection, before TLS. The links remember each IP
    /// that this admits for up to two of `LinkConfig::attempt_window`, to count its connections:
    /// how many IPs this admits in that time is the only bound of that memory.
    fn admit_ip(&self, ip: IpAddr) -> bool;
    /// Asked with the peer's verified hello: its listener address (source IP and the port from
    /// its hello) and its address. Also asked before a dial, with the address given to
    /// `Links::open` and the address the peer must prove. The IP is in canonical form: a mapped
    /// IPv4 address is given as IPv4.
    ///
    /// The links of a peer go by its listener address, so the admission must bind one identity to
    /// one listener address: of two admitted identities that claim one, the first owns it until its
    /// attempt or link ends. An address admitted at any port gets a link and a setup place for each
    /// port it states, until the links hold `LinkConfig::max_connections`.
    fn admit_peer(&self, listener_addr: SocketAddr, address: &I::Address) -> bool;
}
