# snarkos-node-transport

[![Crates.io](https://img.shields.io/crates/v/snarkos-node-transport.svg?color=neon)](https://crates.io/crates/snarkos-node-transport)
[![Authors](https://img.shields.io/badge/authors-Aleo-orange.svg)](https://aleo.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)

The `snarkos-node-transport` crate sets up authenticated TLS 1.3 connections between nodes.

## Overview

The layers of the crate, each built on the one before:

**One connection** (`setup.rs`). Two nodes set up a TLS 1.3 connection (`tls.rs`), and each end proves
its key in a signed hello bound to the session (`hello.rs`), within a deadline for the whole setup. The
node says who it is with `Identity` and whom it admits with `Admission` (`identity.rs`).

Tests share their files with the code. `test_helpers.rs` holds what they share.
