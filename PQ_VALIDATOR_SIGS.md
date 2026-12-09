# Post-quantum validator signatures (prototype)

This branch replaces the Schnorr signatures of the per-round BFT messages with ML-DSA-44
(FIPS 204) signatures. It's a prototype for a network load test (Test 2). It signs and
verifies for real, and it carries the real bytes on the wire and in blocks. It's not for
production.

- snarkOS branch: `proto/pq-validator-sigs`, based on `origin/staging` (`5a7717a91`).
- snarkVM branch: `proto/pq-validator-sigs`, based on `7624941ee`. snarkOS depends on it
  through `path = "../snarkVM-pq-validator-sigs"` in `Cargo.toml`.

## What changes and what doesn't

ML-DSA-44 replaces Schnorr in these places. No Schnorr signature or Schnorr verification is left
on these paths:

- The author's signature on a batch header.
- The endorsements in a batch certificate.
- The `BatchSignature` event, and the primary's signing and verification of it.
- Every check that verifies or counts these signatures: the snarkVM reads and constructors of
  batch headers and certificates, the quorum check in `check_next_block`, the snarkOS proposal and
  signed-proposal checks, and the storage and BFT quorum checks.

These stay as they are:

- The genesis block's `Authority::Beacon` signature (Schnorr).
- The gateway handshake signatures (Schnorr).
- Validator identity: addresses, the committee, leader election, and `bond_validator`.
- Transactions.

## Design

### Scheme and crate

The scheme is ML-DSA-44 from `libcrux-ml-dsa = "=0.0.13"`, with the features `std`,
`mldsa44` and `simd256`, under Apache-2.0.

| Item | Size |
|---|---|
| Signature | 2,420 bytes |
| Verifying key | 1,312 bytes |
| Signing seed | 32 bytes |

Why this crate rather than RustCrypto `ml-dsa 0.1.3`:

- **Faster.** In a preliminary one-off comparison on this machine (not criterion; the criterion
  numbers under "Measurements" supersede it), libcrux took 23.7 µs to make a key, 75 µs to sign
  and 19.5 µs to verify. RustCrypto took 118 µs, 297 µs and 25.6 µs, plus 38 to 73 µs to decode
  a verifying key and 6 µs to decode a signature.
- **Maintained.** It's maintained by Cryspen. Its README states that the portable and AVX2 code
  for field arithmetic, NTT and serialization is formally verified with hax and F*.
- **No `rand_core` conflict.** It takes randomness as plain byte arrays, so it doesn't pull in a
  `rand_core` version that conflicts with snarkVM's.

libcrux has no separate step that decodes a signature: verification unpacks it. The "read" of a
signature in this branch is a length check and a byte copy.

All code that names the scheme sits behind the `ValidatorSignatureScheme` trait in
`ledger/narwhal/validator-signature/src/scheme.rs`, and `ActiveScheme = MlDsa44` selects it. To
swap the scheme (for example to FN-DSA-512), implement the trait and change `ActiveScheme`. A
scheme with a variable-length signature, such as FN-DSA, also needs a length prefix in
`ValidatorSignature`'s encoding, which today is fixed-size. Only ML-DSA-44 is implemented.

### What is signed

The message is the batch ID's 32-byte little-endian encoding, `batch_id.to_bytes_le()`. The
ML-DSA context string is `aleo/narwhal/batch-id/v1`. Signing is hedged: it mixes 32 bytes from
the node's RNG into each signature.

The author signs the batch ID of its header. Each endorser signs the same batch ID.

### Endorsements are explicit pairs

A Schnorr signature lets a reader recover the signer's address from the signature. An ML-DSA
signature doesn't, so each endorsement now names its signer:

- **In memory**, `BatchCertificate` holds `IndexMap<Address<N>, ValidatorSignature>`. A signer
  can't appear twice in a map.
- **On the wire**, each endorsement is the signer's 32-byte address followed by its 2,420-byte
  signature.

A read rejects a certificate that names a signer twice, even if the two signatures differ. So
every place that counts stake or quorum sees one signature per signer. `signers()` returns the
map's keys, and nothing recovers an address from a signature.

### Validator keys and the registry

A validator's ML-DSA key pair comes from its Aleo private key, by a domain-separated hash:

```
seed = SHA-256( u64_le(len(DST)) || DST || u16_le(N::ID) || private_key.seed().to_bytes_le() )
DST  = "aleo/devnet/validator-signing-key-from-account-seed/v1"
```

`seed` is the ML-DSA-44 key generation seed.

**Hazard: devnet only.** Anyone who holds the Aleo private key can derive the ML-DSA key, so a
compromise of one is a compromise of both. The derivation hashes the account seed rather than
`sk_sig`, because a quantum adversary can solve for `sk_sig` from the public address but can't
invert the hash from `seed` to `sk_sig`. A production design would generate an independent
ML-DSA key and bind it to the validator on chain, for example in `bond_validator`. That's out
of scope here. The comments on `ValidatorSigningKey::from_private_key` mark the hazard.

Verifiers look up each validator's verifying key in `ValidatorKeyRegistry<N>`, a process-wide
map from address to verifying key, one per network:

- **Insert-only.** Inserting the same key twice does nothing. Inserting a different key for an
  address that already has one is an error.
- **No curve decode for known signers.** A reader resolves a signer's or author's encoded
  address by an exact 32-byte lookup, so registered addresses decode no curve point. An address
  that isn't registered falls back to the normal `Address` decode. A checked read then fails,
  because there is no key to verify with.
- **Global state.** The registry is global, not passed through the ledger. Moving it into the
  `Committee` or the ledger would mean changing many signatures across both repos, and the
  prototype doesn't need that.

### Registry file

The registry file is JSON:

```json
{
  "scheme": "ML-DSA-44",
  "keys": {
    "aleo1...": "<hex of the 1,312-byte verifying key>"
  }
}
```

The node refuses a file whose `scheme` isn't the active scheme. The file holds only public data.

## Hashes and IDs

No ID or hash commits to these signatures, so no ID definition changes:

| ID or hash | What it commits to |
|---|---|
| `BatchHeader::batch_id()` (`compute_batch_id`) | Author, round, timestamp, committee ID, transmission IDs, previous certificate IDs. It doesn't include the signature, which signs this ID. |
| `BatchCertificate::id()` | The batch ID. |
| `Subdag::to_subdag_root()` | The certificate IDs. |
| Block header | Has a `subdag_root` field, so `header.to_root()` commits to the subdag root, which in turn hashes only certificate IDs. |
| Block hash | `BHP1024(previous_hash, header.to_root())`. |
| Genesis `Authority::Beacon` | Unchanged. |

The byte encodings do change, so their version bytes go up:

- `BatchHeader`: version 1 → 2.
- `BatchCertificate`: version 1 → 2.
- A reader rejects version 1.

Blocks, subdags and authorities keep their version bytes. They hold the new certificates
unchanged. A chain made by this branch is incompatible with one made by `staging`, from the
first block after genesis. Start from a fresh genesis: the development genesis works as is,
because it's a Beacon block with no certificates.

## Changed types and checks

### snarkVM

**New crate:** `ledger/narwhal/validator-signature` (`snarkvm-ledger-narwhal-validator-signature`).

| File | Contents |
|---|---|
| `src/scheme.rs` | `ValidatorSignatureScheme` and `MlDsa44`. |
| `src/signature.rs` | `ValidatorSignature`, a fixed-size byte string with bytes, serde and hex encodings. |
| `src/verifying_key.rs` | `ValidatorVerifyingKey`, built the same way. |
| `src/signing_key.rs` | `ValidatorSigningKey`: `from_seed`, `from_private_key` (devnet only), `sign_batch_id`. |
| `src/registry.rs` | `ValidatorKeyRegistry`: `global`, `insert`, `verify_batch_id`, `read_address`, `load_file`, `to_json`. |
| `benches/signatures.rs` | The criterion comparison with Schnorr. |

**Changed files:**

- `ledger/narwhal/batch-header/src/{lib,bytes}.rs`
  - The `signature` field is now `ValidatorSignature`.
  - `new` derives the signing key. `new_with_signing_key` takes a key.
  - `from` and the checked read verify the author's signature through the registry.
  - The author address resolves through the registry. The version is 2.
  - The compute-key cache is removed.
- `ledger/narwhal/batch-certificate/src/{lib,bytes}.rs`
  - Holds `signatures: IndexMap<Address<N>, ValidatorSignature>`.
  - `from` checks the signature count, that the author isn't an endorser, and every endorsement,
    which it verifies in parallel.
  - A read rejects a repeated signer. The version is 2.
  - Test helpers `endorse` and `endorse_all` added.
- `ledger/narwhal/subdag/src/bytes.rs`, `ledger/authority/src/bytes.rs`: certificates are no
  longer read through the compute-key cache. The authority keeps the cache for the Beacon
  signature.
- `ledger/src/check_next_block.rs`: the quorum check counts `certificate.signers()`, the stored
  addresses, one per signer.
- `ledger/src/test_helpers.rs` and `ledger/src/test_helpers/chain_builder.rs`: sign with
  `endorse`.

### snarkOS

- `node/bft/events/src/batch_signature.rs`: `BatchSignature { batch_id, signer, signature }`. The
  event names its signer, and the reader resolves the signer through the registry.
- `node/bft/src/primary.rs`
  - The primary derives its `ValidatorSigningKey` at startup and registers its own verifying
    key. Startup fails if the registry file holds a different key for this validator.
  - It proposes with `BatchHeader::new_with_signing_key`.
  - It signs peers' batch IDs with `sign_batch_id`.
  - A received `BatchSignature` must name the peer's own address as signer.
- `node/bft/src/helpers/proposal.rs`
  - A proposal holds its endorsements as a map.
  - `add_signature(signer, signature, committee)` verifies through the registry, and keeps only
    the first signature from a signer.
  - The proposal's bytes are (signer, signature) pairs, and a read rejects a repeated signer.
- `node/bft/src/helpers/signed_proposals.rs`: the persisted signed-proposal cache holds
  `ValidatorSignature`, and `is_valid` verifies through the registry.
- `node/bft/src/helpers/storage.rs`, `node/bft/src/helpers/telemetry.rs`: count the stored
  signer addresses.
- `cli/src/commands/developer/validator_keys.rs` (new): `snarkos developer validator-keys`.
- `cli/src/commands/developer/validator_keys.rs` also holds `load_validator_key_registry`, which
  loads the registry from a path, from the `SNARKOS_VALIDATOR_PQ_KEYS` variable, or from the
  development keys.
- `cli/src/commands/start.rs`: `--validator-pq-keys <PATH>`, which loads the registry before the
  node starts.
- `cli/src/commands/developer/scan.rs`: `--validator-pq-keys` and `--dev-num-validators`, because
  scanning reads blocks.
- Test sites in `node/bft` (`bft.rs`, `sync/mod.rs`, `helpers/storage.rs`, `primary.rs`) and
  `node/sync/src/block_sync.rs` sign with `endorse`.

### Tests for the new rules

**One signature per signer:**

- `batch-certificate`: `test_one_signature_per_signer`, `test_duplicate_signer_is_rejected` and
  `test_duplicate_signer_with_distinct_signatures_is_rejected`.
- snarkOS `proposal.rs`: `test_add_signature` (a second, distinct signature from a signer isn't
  added) and `test_read_rejects_a_repeated_signer`.

**Forged or mismatched signatures:**

- `batch-certificate` `test_from_rejects_invalid_signatures` covers a signature over the wrong
  message, a signature labelled with another signer, a flipped bit, an unregistered signer, and
  the author's own signature used as an endorsement.
- `batch-certificate` and `batch-header` `test_reads_reject_bad_signatures` cover flipped bits,
  swapped signers, and the old version.
- `batch-header`: `test_unregistered_author_is_rejected`.
- snarkOS `signed_proposals.rs`: negative cases in `test_is_valid`.

## Running it

### Print the registry

```sh
# Development validators (the keys `snarkos start --dev` uses):
snarkos developer validator-keys --dev-num-validators 4 --output validator-pq-keys.json

# One validator:
snarkos developer validator-keys --private-key <APrivateKey1...>

# Many validators, one private key per line:
snarkos developer validator-keys --private-key-file validators.txt --output validator-pq-keys.json
```

The command prints only addresses and verifying keys, never a private key. Add `--network <id>`
for a network other than mainnet.

### Start a node

Every validator and every client needs the registry, because clients verify certificates when
they sync blocks. Do one of the following:

- Pass `--validator-pq-keys <PATH>`.
- Set `SNARKOS_VALIDATOR_PQ_KEYS=<PATH>`.
- Use development mode (`--dev`, not `--dev-on-prod`) and set neither. The node then derives the
  keys of validators `0..dev-num-validators`.

Outside development mode, a validator or client without a registry refuses to start. A
validator also checks that the registry agrees with the key it derives for itself.

Any other program that reads blocks with snarkVM needs the registry too, because a checked read
of a batch header or certificate verifies its signatures. In snarkOS that's
`snarkos developer scan`. It takes `--validator-pq-keys` or the environment variable and, with
`--dev-key`, falls back to the keys of `--dev-num-validators` development validators (default 4).
External tools must register the keys first with
`ValidatorKeyRegistry::<N>::global().load_file(path)`. The measurement tool used below does
this.

`.ci/test_devnet.sh` works unchanged through the development-mode fallback.

## Gauntlet: a 40-validator AWS devnet

Gauntlet isn't changed on this branch. To run it with this build:

1. **Build** snarkOS from this branch, with snarkVM checked out next to it at
   `../snarkVM-pq-validator-sigs`. The binary is the same for every node.
2. **Generate the registry** once, from the 40 validator private keys gauntlet already
   generates, one per line:
   `snarkos developer validator-keys --private-key-file <keys> --output validator-pq-keys.json`.
   If the validators use `--dev=<i>` keys, use `--dev-num-validators 40` instead. The file is
   public data, about 40 × 2.7 KB of hex.
3. **Distribute the file** to every host: validators, clients and provers. Also give it to any
   tool that parses blocks with snarkVM, such as `snarkos developer scan`, explorers or block
   dumpers.
4. **Point every node at the file.** Add `--validator-pq-keys /path/validator-pq-keys.json` to
   every `snarkos start`, or set `SNARKOS_VALIDATOR_PQ_KEYS` in the service environment. A node
   that runs in dev mode with a full set of development validators can skip this.
5. **Start from a fresh genesis and fresh ledgers.** Certificates are version 2, so old ledgers
   and old binaries can't interoperate.
6. **Check message limits.** BFT events allow up to 256 MiB and block responses 128 MiB.
   Inferred, not measured: a 40-validator certificate holds at least 26 endorsements (a quorum
   of 27 including the author) of 2,452 bytes each, about 64 KB, plus about 2.5 KB of header.
   A subdag with about 40 certificates per round over 2 rounds is then about 5 MB. That fits
   the limits, but per-peer bandwidth rises by roughly the factor in the measurements below.
7. **Watch these metrics:** certificate and block sizes, `BatchSignature` and
   `CertificateResponse` traffic, and the verification time per certificate. With n endorsers,
   that is about n × 20 µs, run in parallel.

## Measurements

All numbers in this section were measured on one machine: an Intel Xeon w9-3475X (72 logical
CPUs), Rust 1.96, Linux 6.17, and builds with `-C target-cpu=skylake` (set in both repos'
`.cargo/config.toml`, which enables the AVX2 path of libcrux). A few rows are marked
"inferred": those are computed from the encodings, not measured.

### Devnet blocks

Two local devnets ran the same way, for 16 minutes each:

- **Before:** `staging` at `5a7717a91`.
- **After:** this branch at `78478007c`. The later commits change only the CLI's `scan`, a
  refactor of registry loading, tests and this document.

Each devnet had 4 validators (`--dev=0..3`). One client started from genesis at the halfway mark
and synced to the tip in both runs; its block hashes match the validators'. Each run used a
release build with `--features dev-network` and the default development transaction load. The
PQ run loaded its registry from a file written by `validator-keys`, not from the dev-mode
fallback.

Blocks were dumped through the REST API, rebuilt with snarkVM, and measured as binary
(`to_bytes_le`) sizes. Genesis is excluded. Each cell gives the median and, in parentheses, the
range.

| Per block | Before: 481 blocks | After: 488 blocks | Ratio of medians |
|---|---|---|---|
| Block bytes | 10,469 (2,531–29,777) | 52,109 (30,291–70,667) | 5.0× |
| Block bytes without transactions | 4,126 (2,526–5,586) | 45,766 (30,286–61,155) | 11.1× |
| Authority (subdag) bytes | 3,746 (2,146–5,206) | 45,386 (29,906–60,775) | 12.1× |
| Certificate bytes, all certificates | 3,710 (2,120–5,170) | 45,350 (29,880–60,739) | 12.2× |
| Certificates | 6 (4–8) | 6 (4–8) | 1× |
| Signatures (authors and endorsements) | 18 (12–24) | 18 (12–24) | 1× |
| Transaction bytes | 6,343 (5–25,357) | 3,174 (5–9,512) | not comparable |

| Per certificate | Before: 3,030 certificates | After: 3,138 certificates | Ratio of medians |
|---|---|---|---|
| Certificate bytes | 602 (506–945) | 7,542 (7,446–7,640) | 12.5× |

Notes on these tables:

- **Signatures per certificate.** Every certificate in both runs had exactly 3 signatures: the
  author and 2 endorsements.
- **Transaction bytes.** The development transaction load isn't controlled, so the two runs
  carried different transactions. Compare "block bytes without transactions" instead.
- **Prediction check.** The certificate sizes match the encoding exactly. A Schnorr signature
  is 128 bytes, so each certificate grows by 2,420 − 128 = 2,292 bytes for the author's
  signature, plus 32 + 2,420 − 128 = 2,324 bytes per endorsement. With 2 endorsements that is
  6,940 bytes: 506 → 7,446 and 602 → 7,542.
- **Block rate.** Both runs made about 30 blocks a minute.
- **JSON size.** Over REST, a block averaged about 19.9 KB of JSON before and 109 KB after
  (total size of the dump divided by the block count). Hex encoding doubles the signature bytes.

| Message (inferred from the encoding) | Before | After |
|---|---|---|
| Author signature in a header | 128 B | 2,420 B |
| One endorsement in a certificate | 128 B | 2,452 B (32 B address and 2,420 B signature) |
| `BatchSignature` event payload | 160 B | 2,484 B |

### Microbenchmarks

These come from the criterion benches in `ledger/narwhal/validator-signature/benches/signatures.rs`
(snarkVM, `cargo bench -p snarkvm-ledger-narwhal-validator-signature`), built in release with
`libcrux-ml-dsa 0.0.13`. Each figure is criterion's point estimate; the interval is in the log.
Every bench signs or verifies the same 32-byte batch ID, on a single thread. The machine was
otherwise lightly loaded (load average about 8 on 72 CPUs).

| Operation | Schnorr (Aleo) | ML-DSA-44 |
|---|---|---|
| Sign | 119.0 µs | 71.5 µs |
| Verify, given the address | 110.4 µs | 24.1 µs (24.6 µs through the registry) |
| Verify and recover the signer | 95.5 µs | not possible; the signer comes from the endorsement |
| Verify a freshly made signature | not measured | 37.6 µs |
| Read a signature from bytes | 32.0 µs checked, 19.8 µs unchecked | 0.12 µs (length check and copy) |
| Resolve the signer's address | 9.6 µs (`Address::read_le`) | 0.07 µs (registry lookup) |
| Derive the key from an Aleo private key | not applicable | 105.3 µs |

Notes on the benchmarks:

- **Derive the key.** The bench runs with the `test-helpers` feature, so this row includes
  computing the address and registering the key. Key generation alone took about 24 µs in the
  preliminary run.
- **Verify a freshly made signature.** This bench signs a new signature before each
  verification, so caches are colder than in the plain verify bench. It's the better estimate
  for a node that verifies certificates it just received.

To verify a certificate with n endorsements, as on a checked read:

- **Before:** n Schnorr verifications that also recover the signer's address, about n × 95 to
  127 µs (verify and recover, plus a checked read).
- **After:** n ML-DSA verifications, about n × 24 to 38 µs, plus the author's.

## Limitations and deviations

**Limitations of the prototype:**

- **Derived keys (devnet only).** The ML-DSA key derives from the Aleo private key, so the two
  keys share one compromise, and nothing on chain binds a validator to its ML-DSA key. The
  registry file is trusted configuration. A production design needs independent keys and an
  on-chain binding, for example through `bond_validator`, plus key rotation.
- **Process-wide registry.** `ValidatorKeyRegistry::global()` is global, insert-only state rather
  than part of the ledger or committee. A node can't drop a key, and a validator that joins
  later needs a registry update and a restart on every node. Tests share one registry per test
  binary.
- **Auto-registration in tests.** Under the snarkVM `test-helpers` feature,
  `ValidatorSigningKey::from_private_key` also registers the derived key. snarkOS enables that
  feature only in dev-dependencies, so release binaries don't auto-register. A test that needs
  an unregistered signer must use `ValidatorSigningKey::from_seed`.
- **Address-decode fallback.** A signer or author address that isn't in the registry is decoded
  as a curve point, then rejected by a checked read. An unchecked read verifies no signature, as
  before this change.
- **Signature verification on reads.** As before, a checked read of a header or certificate
  verifies its signatures. With n endorsers that costs about n × 20 µs per certificate, run in
  parallel. The extra cost of verifying the same certificate again on several paths wasn't
  optimised.
- **Larger JSON.** The REST API returns signatures as hex strings, so blocks in JSON grow about
  twice as much as their binary size.
- **Fixed-size encoding.** `ValidatorSignature` has no length prefix, which suits ML-DSA-44. A
  scheme with variable-length signatures needs one.
- **One scheme.** Only ML-DSA-44 is implemented. The trait is the seam for another scheme.

**Deviations from the repositories' rules and from the brief:**

- **snarkVM backward compatibility.** snarkVM's AGENTS.md asks for backward-compatible encodings.
  This branch bumps the batch header and batch certificate versions and refuses version 1, as the
  brief allows (fresh genesis).
- **New dependency.** The new dependency (`libcrux-ml-dsa` and its `libcrux-*` and `hax-lib`
  crates) is added under the brief's instruction to use a maintained crate. It passes
  `cargo deny check bans licenses sources`.
- **Development-mode fallback.** Without a registry file, a `--dev` node derives the development
  validators' keys, and so does `snarkos developer scan --dev-key`. This isn't in the brief. It
  keeps `.ci/test_devnet.sh` and other dev-mode scripts working without changes. Outside dev mode
  a registry is required. The scan change was needed because `.ci/test_devnet.sh` failed at
  `snarkos developer scan` with `Invalid signature for the batch header: Validator 'aleo1…' has
  no verifying key in the registry`.
- **Path dependency.** snarkOS takes snarkVM by path (`../snarkVM-pq-validator-sigs`). The `git`
  and `rev` lines are kept as comments.
