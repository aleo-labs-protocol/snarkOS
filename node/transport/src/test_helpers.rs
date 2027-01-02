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

//! What the crate's tests share.

use crate::{Admission, Identity, Setup, TlsConfigs};

use snarkos_utilities::locks::parking_lot::Mutex;

use std::{
    collections::BTreeMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The upper bound of every wait in a test.
pub(crate) const WAIT: Duration = Duration::from_secs(5);
/// The IP the accepting end sees.
pub(crate) const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The link id the dialing end chooses.
pub(crate) const LINK: [u8; 16] = [9; 16];

/// Waits for `future`, at most `WAIT`.
pub(crate) async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future).await.expect("the wait took too long")
}

/// An identity whose address is 32 bytes and whose "signature" is a 16-byte keyed checksum of
/// (address, message). It binds a signature to its address and message, which is all these tests
/// need; anyone can forge it.
pub(crate) struct FakeIdentity(pub [u8; 32]);

/// The identity whose address is `[n; 32]`.
pub(crate) fn fake(n: u8) -> Arc<FakeIdentity> {
    Arc::new(FakeIdentity([n; 32]))
}

/// FNV-1a, 64 bits, over `parts`, starting from `seed`.
fn fnv1a(seed: u64, parts: &[&[u8]]) -> u64 {
    parts
        .iter()
        .flat_map(|part| part.iter())
        .fold(seed, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3))
}

/// Two FNV-1a hashes of `address || message`, the second seeded with the first.
fn checksum(address: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let first = fnv1a(0xcbf2_9ce4_8422_2325, &[address, message]);
    let second = fnv1a(first, &[address, message]);
    [first.to_le_bytes(), second.to_le_bytes()].concat()
}

/// By address: the signatures that it made, and those of it that were verified.
type SignatureCounts = BTreeMap<[u8; 32], (usize, usize)>;

/// The counts of every test of the process.
static SIGNATURES: LazyLock<Mutex<SignatureCounts>> = LazyLock::new(Mutex::default);

impl Identity for FakeIdentity {
    type Address = [u8; 32];

    const ADDRESS_BYTES: usize = 32;
    const SIGNATURE_BYTES: usize = 16;

    fn address(&self) -> Self::Address {
        self.0
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        SIGNATURES.lock().entry(self.0).or_default().0 += 1;
        checksum(&self.0, message)
    }

    fn verify(address: &Self::Address, message: &[u8], signature: &[u8]) -> bool {
        SIGNATURES.lock().entry(*address).or_default().1 += 1;
        checksum(address, message) == signature
    }

    fn address_bytes(address: &Self::Address) -> Vec<u8> {
        address.to_vec()
    }

    fn address_from_bytes(bytes: &[u8]) -> Option<Self::Address> {
        bytes.try_into().ok()
    }
}

/// What `fake(n)` sets up connections with. Its listener port is `4000 + n`.
pub(crate) fn setup(n: u8) -> Setup<FakeIdentity> {
    Setup {
        identity: fake(n),
        tls: TlsConfigs::generate().unwrap(),
        listener_port: 4000 + u16::from(n),
        deadline: Duration::from_secs(10),
    }
}

/// Admits every IP, and the peers whose address is in the list.
pub(crate) struct AdmitOnly(pub Vec<[u8; 32]>);

impl Admission<FakeIdentity> for AdmitOnly {
    fn admit_ip(&self, _ip: IpAddr) -> bool {
        true
    }

    fn admit_peer(&self, _listener_addr: SocketAddr, address: &[u8; 32]) -> bool {
        self.0.contains(address)
    }
}

async fn assert_data_flows(from: &mut (impl AsyncWrite + Unpin), to: &mut (impl AsyncRead + Unpin), data: &[u8; 4]) {
    from.write_all(data).await.unwrap();
    from.flush().await.unwrap();
    let mut buf = [0u8; 4];
    to.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, data);
}

/// Sends four bytes each way between the two ends of a connection.
pub(crate) async fn assert_data_flows_both_ways<A, B>(a: &mut A, b: &mut B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    assert_data_flows(a, b, b"ping").await;
    assert_data_flows(b, a, b"pong").await;
}

#[test]
fn fake_identity_binds_address_and_message() {
    let a = fake(1);
    let sig = a.sign(b"hello");
    assert_eq!(sig.len(), FakeIdentity::SIGNATURE_BYTES);
    assert!(FakeIdentity::verify(&a.address(), b"hello", &sig));
    assert!(!FakeIdentity::verify(&a.address(), b"hellp", &sig));
    assert!(!FakeIdentity::verify(&fake(2).address(), b"hello", &sig));
    assert_eq!(FakeIdentity::address_from_bytes(&FakeIdentity::address_bytes(&a.address())), Some(a.address()));
    assert_eq!(FakeIdentity::address_from_bytes(&[0u8; 31]), None);
}
