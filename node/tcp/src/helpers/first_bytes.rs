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

use std::{io, net::SocketAddr, time::Duration};

use tokio::net::TcpStream;

#[cfg(doc)]
use crate::{Config, Tcp};

/// The first bytes of a TLS record that carries a ClientHello.
const TLS_CLIENT_HELLO_PREFIX: [u8; 3] = [0x16, 0x03, 0x01];

/// How long to wait before peeking again while fewer than three matching bytes are buffered.
const PEEK_RETRY: Duration = Duration::from_millis(10);

/// What an inbound connection's first bytes say it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstBytes {
    /// The connection starts with a TLS ClientHello.
    Tls,
    /// The connection starts with anything else.
    Other,
    /// The peer closed before sending a byte.
    Closed,
}

/// Takes over inbound connections that start with a TLS ClientHello: the bytes `16 03 01`, and no
/// other start of a TLS record.
///
/// A connection reaches the sink only if it waits for its first bytes, and it waits only if:
/// - its IP has an established connection on the `Tcp`, inbound or outbound (one still being set
///   up does not count),
/// - its IP is not banned,
/// - fewer than [`Config::max_waiting_per_ip`] connections from its IP are waiting, and
/// - fewer than half of [`Config::max_connections`], rounded up, are waiting in total.
///
/// Only such an IP waits, as a connection that waits holds an inbound permit before any limit or
/// handshake has seen it.
///
/// The conditions are checked once, when the connection arrives. A connection that is already
/// waiting is still handed to the sink if its IP is banned or its other connection ends meanwhile,
/// so the sink checks again what it needs.
///
/// A ClientHello on any other connection never reaches the sink: that connection is handled as a
/// regular connection at once, as on a listener with no sink.
///
/// A connection that waits has up to [`Config::first_bytes_timeout_ms`]. One that:
/// - starts with a ClientHello is handed to the sink;
/// - starts with anything else, or has sent fewer than three bytes by the deadline, is handled as
///   a regular connection (the limits, then the handshake);
/// - is closed before its first byte, or cannot be read, is dropped, as is one still waiting when
///   [`Tcp::shut_down`] is called.
///
/// `Tcp` applies no connection limit to a connection it hands off, sets no socket option on it,
/// and keeps no record of it.
///
/// `Tcp` counts no connection attempt for a connection that ends before its handshake: one that
/// it hands to the sink, one that is closed before its first byte, one that cannot be read. An
/// IP has at most [`Config::max_waiting_per_ip`] such connections at once, and a loopback IP at
/// most [`Config::max_waiting_per_loopback_ip`] where that is set.
pub trait TlsSink: Send + Sync + 'static {
    /// Takes the connection. Its bytes are unread.
    ///
    /// Runs on a runtime worker and must not block: the connection holds one of the listener's
    /// inbound permits until `accept` returns, and [`Tcp::shut_down`] waits for an `accept` in
    /// progress.
    fn accept(&self, stream: TcpStream, addr: SocketAddr);
}

/// Peeks until the first bytes are told apart. Consumes nothing. Has no timeout of its own.
/// Returns `Closed` if the stream ends before its first byte.
/// A close after one or two matching bytes goes unseen, as `peek` keeps returning them.
pub(crate) async fn classify_first_bytes(stream: &TcpStream) -> io::Result<FirstBytes> {
    classify_counting_peeks(stream, &mut 0).await
}

/// As [`classify_first_bytes`]; adds the number of peeks to `peeks`.
async fn classify_counting_peeks(stream: &TcpStream, peeks: &mut usize) -> io::Result<FirstBytes> {
    let mut buf = [0u8; TLS_CLIENT_HELLO_PREFIX.len()];
    loop {
        let n = stream.peek(&mut buf).await?;
        *peeks += 1;
        if n == 0 {
            return Ok(FirstBytes::Closed);
        }
        if buf[..n] != TLS_CLIENT_HELLO_PREFIX[..n] {
            return Ok(FirstBytes::Other);
        }
        if n == buf.len() {
            return Ok(FirstBytes::Tls);
        }
        // `peek` returns at once while the same short data is buffered, so wait before looking again.
        tokio::time::sleep(PEEK_RETRY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// Returns the two ends of a loopback connection: the client and the accepted stream.
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        client.set_nodelay(true).unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn classify_by_the_first_bytes() {
        let cases: [(&[u8], FirstBytes); 4] = [
            (&[0x16, 0x03, 0x01, 0x00, 0xee], FirstBytes::Tls),
            // A small little-endian frame length.
            (&[0x40, 0x00, 0x00, 0x00], FirstBytes::Other),
            // The Noise magic.
            (&[0xAE, 0x1E, 0x00, 0xFF], FirstBytes::Other),
            // A 22-byte router frame.
            (&[0x16, 0x00, 0x00, 0x00], FirstBytes::Other),
        ];
        for (bytes, expected) in cases {
            let (mut client, server) = pair().await;
            client.write_all(bytes).await.unwrap();
            assert_eq!(classify_first_bytes(&server).await.unwrap(), expected, "{bytes:02x?}");
        }
    }

    #[tokio::test]
    async fn classify_tls_one_byte_at_a_time() {
        let (mut client, server) = pair().await;
        let writer = tokio::spawn(async move {
            for b in [0x16u8, 0x03, 0x01, 0x00] {
                client.write_all(&[b]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            client
        });
        assert_eq!(classify_first_bytes(&server).await.unwrap(), FirstBytes::Tls);
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn classify_end_of_stream_is_closed() {
        let (client, server) = pair().await;
        drop(client);
        assert_eq!(classify_first_bytes(&server).await.unwrap(), FirstBytes::Closed);
    }

    #[tokio::test]
    async fn classify_reset_is_an_error() {
        let (client, server) = pair().await;
        client.set_zero_linger().unwrap();
        drop(client);
        assert!(classify_first_bytes(&server).await.is_err());
    }

    #[tokio::test]
    async fn classify_consumes_nothing() {
        let (mut client, mut server) = pair().await;
        client.write_all(&[0x16, 0x03, 0x01, 0x07]).await.unwrap();
        classify_first_bytes(&server).await.unwrap();
        let mut got = [0u8; 4];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, [0x16, 0x03, 0x01, 0x07]);
    }

    #[tokio::test]
    async fn classify_stalled_prefix_waits_between_peeks() {
        let (mut client, server) = pair().await;
        client.write_all(&[0x16, 0x03]).await.unwrap();

        let wait = Duration::from_millis(300);
        let mut peeks = 0;
        let result = tokio::time::timeout(wait, classify_counting_peeks(&server, &mut peeks)).await;
        assert!(result.is_err(), "two matching bytes must not be classified");

        let most = 2 * wait.as_millis() / PEEK_RETRY.as_millis() + 5;
        assert!(peeks > 1 && peeks as u128 <= most, "{peeks} peeks in {wait:?}");
    }

    #[tokio::test]
    async fn classify_partial_prefix_then_close_runs_to_the_deadline() {
        for prefix in [&[0x16][..], &[0x16, 0x03]] {
            let (mut client, server) = pair().await;
            client.write_all(prefix).await.unwrap();
            drop(client);

            let result = tokio::time::timeout(Duration::from_millis(300), classify_first_bytes(&server)).await;
            assert!(result.is_err(), "{prefix:02x?} and a close must not be classified");
        }
    }
}
