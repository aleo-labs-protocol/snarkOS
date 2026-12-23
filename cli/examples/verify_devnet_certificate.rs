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

//! Verify a finalized devnet batch certificate against its historical committee and expected genesis.

use std::{collections::HashSet, io::stdin};

use anyhow::{Result, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use snarkvm::{
    console::account::ValidatorIdentity,
    ledger::{block::Block, committee::Committee, narwhal::BatchCertificate},
    prelude::{Field, FromBytes, Network, TestnetV0, ToBytes},
};

type N = TestnetV0;

#[derive(Parser)]
struct Args {
    /// Verify a batch inside the sub-DAG. The anchor entry also requires leader election.
    #[arg(long, conflicts_with = "block_wire_size")]
    non_anchor: bool,
    /// Read one block from stdin and report its canonical serialized size in bytes.
    #[arg(long)]
    block_wire_size: bool,
}

#[derive(Deserialize)]
struct Input {
    genesis: <N as Network>::BlockHash,
    certificate: BatchCertificate<N>,
    committee: Committee<N>,
}

#[derive(Serialize)]
struct Verified {
    round: u64,
    committee_id: Field<N>,
    batch_id: Field<N>,
    author: String,
    endorsers: Vec<String>,
    signing_stake: u64,
    quorum: u64,
    header_bytes: usize,
    certificate_bytes: usize,
}

fn address(identity: ValidatorIdentity<N>) -> String {
    match identity {
        ValidatorIdentity::Legacy(a) => a.to_string(),
        ValidatorIdentity::Transparent(a) => a.to_string(),
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.block_wire_size {
        let block: Block<N> = serde_json::from_reader(stdin().lock())?;
        serde_json::to_writer(std::io::stdout().lock(), &block.to_bytes_le()?.len())?;
        return Ok(());
    }
    let Input { genesis, certificate, committee } = serde_json::from_reader(stdin().lock())?;
    let bytes = certificate.to_bytes_le()?;
    let mut slice = bytes.as_slice();
    let certificate = BatchCertificate::<N>::read_le(&mut slice)?;
    ensure!(slice.is_empty(), "Trailing certificate bytes");
    ensure!(certificate.committee_id() == committee.id(), "Wrong historical committee");
    certificate.verify_signatures(genesis)?;
    let header = certificate.batch_header();
    header.verify_author(genesis)?;
    if !args.non_anchor {
        ensure!(committee.get_leader(certificate.round())? == certificate.author(), "Unexpected leader for the round");
    }
    let author = certificate.author_identity();
    ensure!(committee.contains_validator_identity(&author)?, "Ineligible author");
    let mut participants = HashSet::from([author]);
    let mut endorsers = Vec::new();
    for signature in certificate.validator_signatures() {
        let signer = header.verify_endorsement(signature, genesis)?;
        ensure!(committee.contains_validator_identity(&signer)?, "Ineligible endorser");
        ensure!(participants.insert(signer), "Repeated signer");
        endorsers.push(address(signer));
    }
    ensure!(committee.is_quorum_threshold_reached(&participants), "Insufficient signing stake");
    let signing_stake = participants.iter().map(|signer| committee.get_stake(*signer)).sum();
    let result = Verified {
        round: certificate.round(),
        committee_id: committee.id(),
        batch_id: certificate.id(),
        author: address(author),
        endorsers,
        signing_stake,
        quorum: committee.quorum_threshold(),
        header_bytes: header.to_bytes_le()?.len(),
        certificate_bytes: bytes.len(),
    };
    serde_json::to_writer(std::io::stdout().lock(), &result)?;
    Ok(())
}
