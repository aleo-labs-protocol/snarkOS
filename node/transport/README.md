# snarkos-node-transport

[![Crates.io](https://img.shields.io/crates/v/snarkos-node-transport.svg?color=neon)](https://crates.io/crates/snarkos-node-transport)
[![Authors](https://img.shields.io/badge/authors-Aleo-orange.svg)](https://aleo.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)

The `snarkos-node-transport` crate sets up authenticated TLS 1.3 connections between nodes and carries
requests and their replies over them as HTTP/2.

## Overview

The layers of the crate, each built on the one before:

**One connection** (`setup.rs`). Two nodes set up a TLS 1.3 connection (`tls.rs`), and each end proves
its key in a signed hello bound to the session (`hello.rs`), within a deadline for the whole setup. The
node says who it is with `Identity` and whom it admits with `Admission` (`identity.rs`).

The TLS key exchange is X25519MLKEM768 and no other group, and the cipher suites are the two with
256-bit keys. The accepting end signs the handshake with a throwaway ML-DSA-65 key, which the dialing
end accepts whatever the key is. A peer is identified by the account signature in its hello alone.

The key exchange is a hybrid of X25519 and ML-KEM-768. A peer is identified by its Aleo account signature,
which is not a post-quantum signature.

**Requests and replies** over one connection, as HTTP/2 (`conn.rs`). A connection carries requests one
way. A `Route` (`route.rs`) states the class of its requests, their limits in bytes and time, and the
largest item of a reply: a reply is a sequence of items, each with its length before it (`items.rs`). The
requesting end is in `request.rs` (`Response`), the serving end in `serve.rs`: the node's `Handler`, the
places of the requests in service, and the counts of what was served and refused. A `Budget`
(`budget.rs`) bounds the bytes of the items that the node's connections hold in assembly, and of the
item that each reply returned last. `rt.rs` runs hyper on the crate's tokio.

**Links** (`link.rs`). A link is two connections between two nodes, both dialed by one of them: the
dialer sends its requests on the first, the acceptor on the second. `Links` holds the links of one
listener: it dials and redials (`open`), takes inbound connections (`accept`), sends requests
(`request`), and tells an `Observer` when a link comes up and when it ends. `LinkConfig` holds their
settings. `sockets.rs` makes the outbound TCP streams and sets the options of a link's sockets.

Start reading at `Links` and `LinkConfig`, then `Route` and `Handler`, then `Identity` and `Admission`.

Tests share their files with the code, but for those of links in `link/tests.rs`. Those in `request.rs`
cover the whole path of a request and its reply, the serving end included. `test_helpers.rs` holds what
they share.
