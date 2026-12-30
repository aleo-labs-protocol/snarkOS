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

//! The signed hello that each end of a connection sends after the TLS handshake.

use crate::{Identity, SetupError, tls::EXPORTER_BYTES};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The largest hello, not counting its length prefix.
pub(crate) const MAX_HELLO_BYTES: usize = 1024;
/// The hello version this build sends.
pub(crate) const HELLO_VERSION: u16 = 1;

/// The first bytes of what a hello's signature covers.
const SIGNATURE_DOMAIN: &[u8] = b"snarkos-link-hello-v1";

// The offsets of the fields of a hello. Integers are little-endian.
const ROLE_OFFSET: usize = 2;
const LINK_ID_OFFSET: usize = 3;
const PORT_OFFSET: usize = 19;
const ADDRESS_OFFSET: usize = 21;

/// Which end sends requests on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// The dialer sends requests.
    Forward = 0,
    /// The acceptor sends requests.
    Reverse = 1,
}

/// Which end of the connection signs a hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Who {
    Dialer = 0,
    Acceptor = 1,
}

/// The verified content of a peer's hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hello<A> {
    /// The lower of the peer's version and `HELLO_VERSION`.
    pub version: u16,
    pub role: Role,
    pub link_id: [u8; 16],
    pub listener_port: u16,
    pub address: A,
}

/// The bytes a hello's signature covers: the domain, who signs, the exporter value of the
/// connection, and every hello byte before the signature.
pub(crate) fn signed_message(who: Who, exporter: &[u8; EXPORTER_BYTES], body: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, &[who as u8], exporter, body].concat()
}

/// The bytes of this node's hello, signature included, without the length prefix.
pub(crate) fn encode<I: Identity>(
    identity: &I,
    who: Who,
    exporter: &[u8; EXPORTER_BYTES],
    role: Role,
    link_id: [u8; 16],
    listener_port: u16,
) -> Vec<u8> {
    const { assert!(ADDRESS_OFFSET + I::ADDRESS_BYTES + I::SIGNATURE_BYTES <= MAX_HELLO_BYTES) };

    let address = I::address_bytes(&identity.address());
    assert_eq!(address.len(), I::ADDRESS_BYTES);

    let mut hello = Vec::with_capacity(ADDRESS_OFFSET + I::ADDRESS_BYTES + I::SIGNATURE_BYTES);
    hello.extend_from_slice(&HELLO_VERSION.to_le_bytes());
    hello.push(role as u8);
    hello.extend_from_slice(&link_id);
    hello.extend_from_slice(&listener_port.to_le_bytes());
    hello.extend_from_slice(&address);

    let signature = identity.sign(&signed_message(who, exporter, &hello));
    assert_eq!(signature.len(), I::SIGNATURE_BYTES);
    hello.extend_from_slice(&signature);
    hello
}

/// Parses and verifies a hello that `who` must have signed on the connection with `exporter`.
pub(crate) fn decode<I: Identity>(
    bytes: &[u8],
    who: Who,
    exporter: &[u8; EXPORTER_BYTES],
) -> Result<Hello<I::Address>, SetupError> {
    // The signature is the last bytes, whatever the version. Fields of later versions sit before
    // it: they are covered by the signature and not parsed.
    let address_end = ADDRESS_OFFSET + I::ADDRESS_BYTES;
    let signature_offset = bytes
        .len()
        .checked_sub(I::SIGNATURE_BYTES)
        .filter(|offset| *offset >= address_end)
        .ok_or(SetupError::HelloMalformed("too short"))?;
    let (body, signature) = bytes.split_at(signature_offset);

    let version = u16::from_le_bytes([body[0], body[1]]);
    if version == 0 {
        return Err(SetupError::HelloVersion(version));
    }
    // Only later versions have fields between the address and the signature.
    if version == 1 && body.len() != address_end {
        return Err(SetupError::HelloMalformed("wrong length for version 1"));
    }
    let role = match body[ROLE_OFFSET] {
        0 => Role::Forward,
        1 => Role::Reverse,
        _ => return Err(SetupError::HelloMalformed("unknown role")),
    };
    let mut link_id = [0u8; 16];
    link_id.copy_from_slice(&body[LINK_ID_OFFSET..PORT_OFFSET]);
    let listener_port = u16::from_le_bytes([body[PORT_OFFSET], body[PORT_OFFSET + 1]]);
    let address = I::address_from_bytes(&body[ADDRESS_OFFSET..address_end])
        .ok_or(SetupError::HelloMalformed("not an address"))?;

    if !I::verify(&address, &signed_message(who, exporter, body), signature) {
        return Err(SetupError::BadSignature);
    }
    Ok(Hello { version: version.min(HELLO_VERSION), role, link_id, listener_port, address })
}

/// Writes the length prefix and the hello, and flushes.
pub(crate) async fn write_hello<W: AsyncWrite + Unpin>(w: &mut W, hello: &[u8]) -> Result<(), SetupError> {
    let length = match u16::try_from(hello.len()) {
        Ok(length) if hello.len() <= MAX_HELLO_BYTES => length,
        _ => return Err(SetupError::HelloTooLarge(hello.len())),
    };
    let frame = [&length.to_le_bytes(), hello].concat();
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one framed hello. Refuses a length above `MAX_HELLO_BYTES` before reading the body.
pub(crate) async fn read_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, SetupError> {
    let length = usize::from(r.read_u16_le().await?);
    if length > MAX_HELLO_BYTES {
        return Err(SetupError::HelloTooLarge(length));
    }
    let mut hello = vec![0u8; length];
    r.read_exact(&mut hello).await?;
    Ok(hello)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{FakeIdentity, fake};

    use std::time::Duration;

    const E: [u8; 32] = [7u8; 32];
    const L: [u8; 16] = [5u8; 16];

    #[test]
    fn wire_constants() {
        assert_eq!(MAX_HELLO_BYTES, 1024);
        assert_eq!(HELLO_VERSION, 1);
        assert_eq!((Role::Forward as u8, Role::Reverse as u8), (0, 1));
    }

    #[test]
    fn known_answer() {
        let domain = b"snarkos-link-hello-v1";
        // Version 1, the reverse role, the link id, port 4130, the address of `fake(1)`.
        let body = [&[1u8, 0][..], &[1], &[9; 16], &[0x22, 0x10], &[1; 32]].concat();
        let signed = [&domain[..], &[0], &E, &body].concat();
        assert_eq!(signed_message(Who::Dialer, &E, &body), signed);
        assert_eq!(signed_message(Who::Acceptor, &E, &body)[domain.len()], 1);

        let hello = encode(&*fake(1), Who::Dialer, &E, Role::Reverse, [9; 16], 4130);
        let (encoded, signature) = hello.split_at(body.len());
        assert_eq!(encoded, body);
        assert!(FakeIdentity::verify(&[1; 32], &signed, signature));
    }

    #[test]
    fn round_trip() {
        let a = fake(1);
        let bytes = encode(&*a, Who::Dialer, &E, Role::Reverse, L, 4130);
        assert_eq!(bytes.len(), 21 + 32 + 16);
        let hello = decode::<FakeIdentity>(&bytes, Who::Dialer, &E).unwrap();
        assert_eq!(hello, Hello {
            version: 1,
            role: Role::Reverse,
            link_id: L,
            listener_port: 4130,
            address: a.address()
        });
    }

    // The same bytes on a connection with another exporter value.
    #[test]
    fn replayed_hello_is_rejected() {
        let bytes = encode(&*fake(1), Who::Dialer, &E, Role::Forward, L, 4130);
        assert!(matches!(decode::<FakeIdentity>(&bytes, Who::Dialer, &[8u8; 32]), Err(SetupError::BadSignature)));
    }

    // The dialer's hello sent back as the acceptor's.
    #[test]
    fn reflected_hello_is_rejected() {
        let bytes = encode(&*fake(1), Who::Dialer, &E, Role::Forward, L, 4130);
        assert!(matches!(decode::<FakeIdentity>(&bytes, Who::Acceptor, &E), Err(SetupError::BadSignature)));
    }

    #[test]
    fn flipped_role_is_rejected() {
        let mut bytes = encode(&*fake(1), Who::Dialer, &E, Role::Forward, L, 4130);
        bytes[2] = 1;
        assert!(matches!(decode::<FakeIdentity>(&bytes, Who::Dialer, &E), Err(SetupError::BadSignature)));
    }

    #[test]
    fn changed_port_link_id_or_address_is_rejected() {
        // The link id, the port, the address.
        for index in [3usize, 19, 21] {
            let mut bytes = encode(&*fake(1), Who::Dialer, &E, Role::Forward, L, 4130);
            bytes[index] ^= 1;
            assert!(matches!(decode::<FakeIdentity>(&bytes, Who::Dialer, &E), Err(SetupError::BadSignature)));
        }
    }

    #[test]
    fn version_2_hello_is_accepted() {
        // Version 2, the version 1 fields, 9 unknown bytes, then a signature over all of it.
        let a = fake(1);
        let mut body = Vec::new();
        body.extend_from_slice(&2u16.to_le_bytes());
        body.push(0);
        body.extend_from_slice(&L);
        body.extend_from_slice(&4130u16.to_le_bytes());
        body.extend_from_slice(&FakeIdentity::address_bytes(&a.address()));
        body.extend_from_slice(&[0xAB; 9]);
        let sig = a.sign(&signed_message(Who::Dialer, &E, &body));
        body.extend_from_slice(&sig);
        let hello = decode::<FakeIdentity>(&body, Who::Dialer, &E).unwrap();
        assert_eq!(hello.version, 1);
        assert_eq!(hello.address, a.address());
    }

    #[test]
    fn version_1_hello_with_extra_bytes_is_rejected() {
        // Version 1, nine bytes after the address, then a signature over all of it.
        let a = fake(1);
        let mut body = encode(&*a, Who::Dialer, &E, Role::Forward, L, 4130);
        body.truncate(21 + 32);
        body.extend_from_slice(&[0xAB; 9]);
        let sig = a.sign(&signed_message(Who::Dialer, &E, &body));
        body.extend_from_slice(&sig);
        assert!(matches!(decode::<FakeIdentity>(&body, Who::Dialer, &E), Err(SetupError::HelloMalformed(_))));
    }

    #[test]
    fn malformed_hellos_are_rejected() {
        let good = encode(&*fake(1), Who::Dialer, &E, Role::Forward, L, 4130);
        assert!(matches!(
            decode::<FakeIdentity>(&good[..good.len() - 1], Who::Dialer, &E),
            Err(SetupError::HelloMalformed(_))
        ));
        assert!(matches!(decode::<FakeIdentity>(&good[..20], Who::Dialer, &E), Err(SetupError::HelloMalformed(_))));
        let mut v0 = good.clone();
        v0[0] = 0;
        v0[1] = 0;
        assert!(matches!(decode::<FakeIdentity>(&v0, Who::Dialer, &E), Err(SetupError::HelloVersion(0))));
        let mut role = good.clone();
        role[2] = 2;
        assert!(matches!(decode::<FakeIdentity>(&role, Who::Dialer, &E), Err(SetupError::HelloMalformed(_))));
    }

    #[tokio::test]
    async fn framed_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_hello(&mut a, b"abc").await.unwrap();
        assert_eq!(read_hello(&mut b).await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn oversized_hello_is_refused_unread() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        // The length only; no body follows.
        a.write_all(&1025u16.to_le_bytes()).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(2), read_hello(&mut b)).await;
        assert!(matches!(read, Ok(Err(SetupError::HelloTooLarge(1025)))));
    }

    #[tokio::test]
    async fn hello_of_exactly_1024_bytes_is_read() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        a.write_all(&1024u16.to_le_bytes()).await.unwrap();
        a.write_all(&[0xAB; 1024]).await.unwrap();
        assert_eq!(read_hello(&mut b).await.unwrap(), [0xAB; 1024]);
    }

    #[tokio::test]
    async fn write_hello_refuses_more_than_1024_bytes() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        assert!(matches!(write_hello(&mut a, &[0; 1025]).await, Err(SetupError::HelloTooLarge(1025))));
        write_hello(&mut a, &[0xAB; 1024]).await.unwrap();
        assert_eq!(read_hello(&mut b).await.unwrap(), [0xAB; 1024]);
    }
}
