# Proof padding: a load test for proofs of post-quantum size

This branch (`proto/pq-proof-padding`, snarkOS and snarkVM) makes transactions carry proofs of post-quantum size, and makes verifying them cost post-quantum time. It is for **development networks only**. It answers the question in `post-quantum-research/notes/25` (steps 2 and 3): what larger proofs and slower verification do to rounds, fetches, sync, mempools and bandwidth.

The padding travels every real path, because it is part of the proof's bytes:

- REST submission;
- router gossip (`UnconfirmedTransaction`);
- BFT transmission fetches;
- batch certificates' checksums;
- storage;
- block sync (`BlockResponse`) and the CDN.

With no settings, a node behaves as today, except for proof parsing (see [Format](#format)).

## Settings

All settings come from environment variables, so one build serves a whole grid of runs. Unset means today's behaviour. Every node of a network must use the same settings. A node reads them once, at startup, logs them, and stops on an invalid value.

| Variable | Values | Default | Effect |
|---|---|---|---|
| `PQ_PROOF_PADDING_DECODE` | `none`, `field` | `none` | How a node decodes a padding blob. `none` reads the bytes. `field` also parses each 32 bytes as a canonical scalar field element, as a prime-field verifier would have to, and rejects the proof otherwise. |
| `PQ_VERIFY_EXTRA_US_EXECUTION` | microseconds | 0 | Busy-spin time after each real Varuna verification of an execution proof. |
| `PQ_VERIFY_EXTRA_US_FEE` | microseconds | 0 | The same, for each fee proof. |
| `PQ_ROUTER_BLOCK_RESPONSE_MAX_MIB` | 1 to 4095 | 128 | The router's frame cap for `BlockResponse` (5 blocks per response, unchanged). |
| `PQ_GATEWAY_MAX_FRAME_MIB` | 1 to 4095 | 256 | The gateway's frame cap for every BFT event. |
| `PQ_ROCKSDB_BLOB_MIN_SIZE` | bytes | unset | RocksDB keeps values of at least this size in blob files, which compaction does not rewrite. Unset: no blob files. |
| `PQ_ROCKSDB_BLOB_GC` | `1` | unset | With blob files, compaction also garbage-collects them. |
| `PQ_ROCKSDB_STATS_SECS` | seconds | unset | RocksDB dumps its stats to `LOG` in the ledger directory this often, and the node logs a `RocksDB writes:` line every 15 s (see [Disk writes](#disk-writes)). |
| `PQ_BFT_SPLIT_CERTIFICATE_IDS` | `1` | unset | A validator keeps each stored transmission's certificate IDs in a map of their own, so a certificate does not rewrite the transmissions it refers to. |

The last four are local to a node: nodes of one network may differ. A ledger must keep one value of `PQ_BFT_SPLIT_CERTIFICATE_IDS`, so start from a fresh ledger when changing it.

The padding sizes are not node settings. The submitter chooses them, per transaction (see [Tools](#tools)).

The fee exemption is not a setting: a `dev-network` build always excludes padding from the storage fee (see [Fees](#fees)).

## Format

A proof is written as a version byte followed by its body.

| Version | Body |
|---|---|
| 1 (today) | the Varuna batch proof |
| 2 (new) | the Varuna batch proof, then a `u32` little-endian length `L`, then `L` bytes of padding |

- `Proof::new` still produces version 1. Only padding makes a version 2 proof, and an unpadded proof is written exactly as today.
- `L` must be at most `LATEST_MAX_TRANSACTION_SIZE` (2,304,000 bytes); the transaction's own size limit applies on top.
- Verification ignores the blob. Equality and serialization include it, so a padded transaction re-serializes byte for byte.
- Every reader accepts version 2: bytes (`read_le`, and `read_le_unchecked` for bincode and storage), and the bech32m string in JSON. In `field` mode the field check also runs on the unchecked path, so storage and sync pay it too.
- **Every build of this branch parses version 2, whatever the settings.** An unmodified node rejects a padded proof as an unknown version. So do not mix this branch with other builds in one network.

Code: `snarkVM/synthesizer/snark/src/proof/{mod,bytes}.rs`, `snarkVM/synthesizer/snark/src/pq_padding.rs`.

## What padding changes, and what it leaves alone

**IDs and commitments do not hash the proof** *(verified in code and by tests)*.

- The transaction ID is a BHP Merkle root over the transition IDs and the fee transition ID (`ledger/block/src/transaction/merkle.rs`).
- The execution ID is the root of the execution tree over transition IDs.
- The block's transactions root uses transaction IDs.
- The fee proof binds to the execution ID as a public input, and that does not change.
- Test `test_padding_leaves_ids_unchanged` (snarkVM `ledger/block`) pads both proofs and checks that the transaction ID, execution ID, transition IDs, `tcm`s, input and output IDs, and fee leaf are unchanged. It also checks that bytes, unchecked bytes, JSON and bincode all round-trip.

**The transmission checksum does hash the proof** *(verified in code)*.

- `Data::to_checksum` is SHA3 over the transaction's full bytes, padding included. It feeds:
  - `TransmissionID::Transaction(id, checksum)`, so batch headers and the subdag commit to the padded bytes;
  - the key of the partially verified transaction cache (`synthesizer/src/vm/verify.rs`);
  - the ledger's checks that a block's transactions match its subdag (`ledger/src/helpers/bft.rs`, `ledger/block/src/verify.rs`), including aborted ones rebuilt with `to_unconfirmed_transaction`.
- So **padding must be applied before a transaction is first broadcast**, and must never change afterwards. The tools pad at submit time, which meets this.
- It is also why `none` mode keeps the blob's bytes rather than skipping them: dropping them would change the checksum.
- Two copies of one transaction with different padding have the same ID and different checksums. A node treats the second as a duplicate by ID.
- A padded copy of a transaction the node has already verified unpadded misses the cache, and is verified again *(test `test_check_transaction_with_padded_proofs`)*.

## Verification time

- The spin runs inside `Trace::verify_execution_proof` and `Trace::verify_fee_proof`, right after the real batch verification, whether it passed or failed.
- Every verification goes through these two functions: all paths reach `VM::check_transaction`, then `check_execution_internal` or `check_fee_internal`, then `Process::verify_execution` or `verify_fee` *(from code)*.
  - **Measured on the devnet** (by the nodes' existing `snarkos_verification_transaction_checks_total{site}` series and the spin counters): REST submission, worker transmission checks, the proposer's checks, router relay on clients, and block sync on late clients.
  - **The commit path** goes through `check_transaction` too *(from code)*, but finds its transactions in the cache, so in practice it does not spin: validators verified about one execution proof per distinct transaction *(measured)*.
- **The spin runs only on a cache miss**, as a real verifier would: a cache hit in `check_transaction` skips proof verification.
- **CDN sync does not verify proofs today, so it does not spin.** Builds with `dev_skip_checks` skip verification too.
- It is a busy-wait (`std::hint::spin_loop`), so it shows as CPU, on the thread that verifies.
- The node counts execution proofs, fee proofs and spin time (see [Metrics](#metrics)).
- **A node verifies each fee proof about twice** *(measured; existing staging behaviour)*. REST and the consensus inbound queue first check the fee alone (`VM::check_fee`), which does not fill the cache, then `check_transaction` verifies the fee again with the execution. So per admitted transaction a validator spends one execution spin plus two fee spins; a syncing client, one of each. A model that assumes one fee verification undercounts CPU.

## Fees

- The fee proof is never priced, so padding it costs nothing.
- The execution proof is priced by the storage term of `execution_cost`. On a `dev-network` build, that term excludes the padding: exactly the blob plus its 4-byte length prefix. So estimating and checking agree, and a padded transaction pays what its unpadded twin pays.
- This exemption is compiled in for `dev-network`, not taken from the environment, so nodes cannot disagree about it.
- Tests: `test_execution_cost_of_padded_proof` (snarkVM `process`), and `test_check_transaction_with_padded_proofs` (snarkVM `synthesizer`) under both feature sets. Without `dev-network`, padding the execution proof makes the fee insufficient and the transaction is rejected.

## Metrics

New Prometheus series, with `--metrics`:

| Series | What it counts |
|---|---|
| `snarkos_bft_round_advances_total` | rounds the node's storage advances |
| `snarkos_bft_primary_certified_batches` | batches the node certified (existing) |
| `snarkos_bft_leader_timeouts_total` | even rounds where the leader's certificate did not arrive in time, once per round |
| `snarkos_bft_transmission_fetch_timeouts_total` | transmission fetches that timed out |
| `snarkos_bft_certificate_fetch_timeouts_total` | certificate fetches that timed out |
| `snarkos_bft_commit_lag_rounds` | storage round minus the ledger's latest committed round |
| `snarkos_router_bytes_total{direction, type}` | router bytes in and out, per message type, including the frame prefix |
| `snarkos_gateway_bytes_total{direction, type}` | gateway bytes in and out, per event type, including the frame prefix |
| `snarkos_consensus_transaction_receipts_total{path}` | transactions received, per path: `rest`, `router` (gossip), `gateway` (fetched transmissions) |
| `snarkos_consensus_transaction_receipts_distinct_total` | distinct transaction IDs received, over a window of the last 100,000 IDs |
| `snarkos_consensus_mempool_transactions`, `snarkos_consensus_mempool_bytes` | transactions in the queue, and their serialized bytes |
| `snarkos_verification_execution_proofs_total`, `..._fee_proofs_total`, `..._extra_spin_micros_total` | proofs verified (cache misses), and spin time |
| `snarkos_bft_proposal_cache_bytes_total` | bytes written to the proposal cache file |
| `snarkvm_rocksdb_user_write_bytes_total`, `..._wal_write_bytes_total`, `..._blob_write_bytes_total` | key and value bytes put into RocksDB, bytes written to its write-ahead log, and bytes written to blob files (a part of the existing flush and compaction counters) |

**Gossip amplification** is the copies of each transaction a node receives from peers: `receipts_total{path="router"}` plus `receipts_total{path="gateway"}`, divided by `receipts_distinct_total`. Adding `path="rest"` also counts the original submission.

## Tools

`snarkos developer pq-load` has four subcommands. Each takes `--network`, as other developer commands do.

| Command | What it does |
|---|---|
| `pad` | Reads proved transactions as JSON lines and writes them with padded proofs: `--execution-proof-size`, `--fee-proof-size` (bytes, the proof's total size; 0 leaves it unpadded), `--kind field` (default) or `bytes`. The library function is `Transaction::with_padded_proofs`. |
| `prove` | Proves a pool of distinct `transfer_public` transactions for a development network, offline, plus funding transactions that give extra senders their balances. |
| `submit` | Submits funding transactions and waits for them; then submits the pool at `--tps` for `--duration`, round-robin over `--endpoints`, padding each transaction just before it is sent. Logs each submission as CSV. |
| `measure` | Reads a range of blocks over REST and writes per block: bytes, transactions, proof and padding bytes, certificates. With `--submitted`, counts how many submitted transactions confirmed. |

Padding is incompressible: random canonical field elements by default, or random bytes with `--kind bytes`. Field elements pass both decode modes; random bytes pass only `none`.

`prove` needs no running network. It proves against the fixed development genesis state root (`Field::one()`, which a `dev-network` ledger accepts at every height) and a given height, default 100. So one pool serves every fresh development network, as long as the network has reached the same consensus version (V24, height 27 in development) before the pool is submitted. Senders are the development validators (funded at genesis) and `--extra-senders` derived from `--seed`.

`scripts/pq-proof-padding-devnet.sh` runs one cell of the grid locally (see [Running locally](#running-locally)).

## Running locally

Build once, with both features. The binary is both node and tools:

```bash
cargo build --release --features dev-network,metrics
SNARKOS=$PWD/target/release/snarkos
```

Prove a pool once. It serves every fresh development network and every padding size. 1,300 transactions took 9 minutes on 16 threads *(measured: 6.6 CPU-seconds per transaction)*.

```bash
$SNARKOS developer --network 0 pq-load prove --output pool.jsonl --funding-output funding.jsonl \
  --count 1300 --extra-senders 12 --jobs 16
```

Run one cell. Node settings pass through the environment:

```bash
RUN_DIR=$PWD/runs/padded-5 POOL=pool.jsonl FUNDING=funding.jsonl SNARKOS=$SNARKOS \
  TPS=5 DURATION=120 EXEC_PROOF_SIZE=500000 FEE_PROOF_SIZE=500000 \
  PQ_PROOF_PADDING_DECODE=field PQ_VERIFY_EXTRA_US_EXECUTION=20000 PQ_VERIFY_EXTRA_US_FEE=5000 \
  PQ_ROUTER_BLOCK_RESPONSE_MAX_MIB=256 \
  scripts/pq-proof-padding-devnet.sh
```

The script:

1. starts 4 validators and a client, with `--no-dev-txs`, `--rest-rps 100000` and `--metrics`, on ports offset by `PORT_OFFSET` (200);
2. waits for height 30, past the last development consensus version (V24 at 27);
3. submits the funding transactions and waits for them;
4. submits the pool at `TPS` for `DURATION` seconds to the 4 validators and the client in turn;
5. halfway through, starts a second client from genesis;
6. after `DRAIN` seconds, scrapes every node's metrics, waits for the second client to reach the tip, measures the blocks, and reports each node's CPU.

`RUN_DIR` keeps everything: node logs, `metrics-<node>.txt`, `submit.csv` (one row per submission), `blocks.csv` (one row per block) and `run.log`.

## What the production-scale harness needs

The plan (`notes/25`, step 3) runs this on AWS with 40 validators, through `snarkOS-gauntlet`. What that needs:

- **A `dev-network` build, with `--dev-num-validators 40`**, not gauntlet's `testnet` mode. Both the fee exemption and `prove`'s fixed genesis state root depend on `dev-network`; without it, padded transactions fail the fee check *(shown by `test_check_transaction_with_padded_proofs`)*.
- **The same `PQ_*` environment on every node**, set through the node's service environment.
- **A pool proved once.** At 6.6 CPU-seconds per transaction *(measured)*, a 15-minute cell at 50 TPS needs 45,000 transactions, about 83 CPU-hours *(inferred)*: an hour or two on a few large instances. The pool is reusable across cells and fresh networks, because padding happens at submit time and the genesis state root is fixed. Use enough senders: `--extra-senders` in the hundreds, funded in a first phase.
- **Several submitter hosts.** A transaction padded to 1 MB is about 1.6 MB of JSON (bech32 encoding) *(measured)*. At 50 TPS that is about 80 MB/s, 640 Mbit/s, of submission traffic *(inferred)*, which should not share links with the validators being measured. `pq-load submit` pads on several threads; each host takes a slice of the pool (`--skip`) and a share of the rate.
- **Nodes with `--rest-rps` raised**, since one submitter sends many requests a second.
- **At most about 1.15 MB per proof.** The transaction size limit (2,304,000 bytes) caps the two proofs together; the JSON of such a transaction, about 3.7 MB, fits the REST body limit of twice that (4.6 MB). Larger candidates need the limit raised, which is a consensus change.
- **Per-node metrics scraped as time series** (Prometheus), not end-of-run snapshots, plus per-process CPU, network in and out, and disk from the host.
- **A late client and a validator restart per cell**, as the plan lists. The restart is not scripted here.

### Integrating with gauntlet's `tx_submitter`

`tx_submitter` (gauntlet `tools/tx_submitter`) downloads a zip of JSON-lines files from S3 (`executions-<network>-<n>val-*.txt`), then posts every line at once, behind semaphores, to `http://<ip>:3030/<network>/transaction/broadcast` (the v1 route), and scans blocks for the IDs. Two ways in, neither implemented:

- **Pre-step (smallest change).** Run `snarkos developer pq-load pad --input executions-….txt --output …` over the extracted files before `tx_submitter` reads them. Padding keeps IDs, so its block scan still matches. It still has no rate control.
- **Replace the send loop.** Use `pq-load submit` for the load and keep `tx_submitter`'s block scan, or port the rate-paced loop into it. This is what the grid needs: a controlled TPS, not a burst.

Either way, the zip holds `transfer_public` transactions from `pq-load prove` instead of today's 40 saved executions.

## Local results (2026-12-09)

**Setup** *(measured)*:
- One shared host (72 cores, 125 GB; other jobs used about 14 cores throughout), over loopback: no latency and no bandwidth limits.
- 4 validators and a client, plus a late client from mid-load. A release build with `dev-network,metrics`.
- A pool of 1,300 `transfer_public` transactions from 16 senders, submitted for 120 s round-robin to the 4 validators and the client.
- "Padded" cells: both proofs padded to 500,000 bytes each with field elements (`--kind field`), so each transaction is 1,001,312 bytes. Nodes ran `PQ_PROOF_PADDING_DECODE=field`, a spin of 20 ms per execution proof and 5 ms per fee proof (an arbitrary point near the cold-verify column of `notes/25` §2), and a 256 MiB router frame, unless the cell says otherwise.
- "Control" cells: no padding, no spin, default settings.
- Every figure is from the run's files (`blocks.csv`, `metrics-<node>.txt`, `run.log`); CPU is per process, from `/proc`, over the 150 s from load start to the end of a 30 s drain.

| Cell | Blocks in window | Block interval, mean / max | Accepted / submitted | Largest block | Largest 5 consecutive blocks | Validator CPU, cores (mean of 4) | Spin, validator 0 | Copies received, validator 0 | Late client |
|---|---:|---|---|---:|---:|---:|---:|---:|---|
| Control, 2 TPS | 74 | 2.05 / 3 s | 240 / 240 | 0.04 MB | 0.10 MiB | 0.42 | 0 | 1.11 | synced |
| Padded, 2 TPS | 74 | 2.07 / 3 s | 240 / 240 | 6.0 MB | 22.9 MiB | 1.09 | 7.8 s | 1.54 | synced |
| Control, 5 TPS | 76 | 2.01 / 3 s | 600 / 600 | 0.05 MB | 0.20 MiB | 0.80 | 0 | 1.11 | synced |
| Padded, 5 TPS | 53 | 2.88 / 4 s | 600 / 600 | 19.0 MB | 86.9 MiB | 3.31 | 18.5 s | 1.76 | synced |
| Control, 10 TPS | 75 | 2.04 / 3 s | 1,200 / 1,200 | 0.09 MB | 0.35 MiB | 1.11 | 0 | 1.09 | synced |
| Padded, 10 TPS, run 1 | 6 | 7.0 / 24 s | 258 / 1,200 ¹ | 169 MB | 246 MiB | 5.87 | 28.0 s | 1.58 | synced ² |
| Padded, 10 TPS, run 2 (profiled) | 16 | 8.4 / 21 s | 1,152 / 1,200 | 192 MB | 689 MiB | 6.16 | 36.6 s | 1.61 | synced |
| Padded, 10 TPS, **128 MiB frame** | 16 | 10.1 / 43 s | 1,182 / 1,200 | 431 MB | 857 MiB | 5.73 | 35.8 s | 1.46 | **stuck at 35 of 48** |
| Padded, 10 TPS, **decode `none`, no spin** (profiled) | 11 | 9.8 / 21 s | 925 / 1,200 | 184 MB | 730 MiB | 5.99 | 0 | 1.25 | synced |
| Padded, 10 TPS, **512 MiB frame, client joins after the load** | 17 | 8.6 / 20 s | 1,200 / 1,200 | 195 MB | 720 MiB | 5.84 | 36.6 s | 1.60 | **stuck at 40 of 48** |
| **Spin only**, 10 TPS (no padding) | 74 | 2.07 / 3 s | 1,200 / 1,200 | 0.11 MB | 0.38 MiB | 2.94 | 37.4 s | 1.40 | synced |

¹ At the end of the drain, 314 transactions (314 MB) were still in validator 0's mempool.
² Trivially: the chain had only reached height 37.

"Blocks in window" counts from the height at load start to the height at the end of the drain. "Copies received" is (router + gateway receipts) / distinct transactions. No submission was refused and none was rejected (`measure` counts rejections).

### What the runs show

1. **Padding travels every path, and padded transactions confirm** *(measured)*. All padded transactions in the 2 and 5 TPS cells were accepted. Late clients synced from genesis through blocks of padded transactions (via `BlockResponse`, verifying every proof). The bytes match exactly: every padded block is 998,024 bytes of padding per transaction plus about 3.3 KB of everything else.
2. **Up to 5 MB/s of transactions, this 4-validator network keeps up** *(measured)*. At 5 TPS × 1 MB, the block interval grows from 2.0 s to 2.9 s and each validator uses 3.3 cores instead of 0.8.
3. **At 10 MB/s it falls behind, and the commit path is where** *(measured)*.
   - Rounds slow and blocks bunch: 170 to 430 MB blocks, 7 to 10 s apart.
   - In run 1, the commit of a 169-transaction block took 80 s and the next, 321 transactions, 66 s, while proposals waited ("not ready yet"). Every validator ran at about 6 cores.
   - On validator 0, fetch and leader timeouts stayed rare (0 to 7 and 0 to 3 per cell): the BFT slowed rather than failing. The network recovered after the load.
   - The runs differ a lot from one another (6 to 16 blocks in the window); treat the 10 TPS rows as one regime, not as precise points.
4. **The cost is per byte, not per proof** *(measured)*.
   - The decode-`none`, no-spin cell used as much CPU (6.0 cores) and was as slow as the field, spin cells. So neither the field check nor the spin drives it.
   - The spin itself is exactly as configured: validator 0's counter equals 20 ms × execution proofs + 5 ms × fee proofs.
   - **The spin shows in CPU, at several times its own length** *(measured)*. With spin and no padding at 10 TPS, validators used 2.94 cores against 1.11 for the control: 1.83 cores more, of which the spin counter accounts for 0.25. The rest is presumably other threads waiting on the spinning verifier *(inferred; not profiled)*. So the spin overstates a verifier's CPU, and the model should take verification CPU from the counter, not from process CPU. Slower verification also raised copies received from 1.09 to 1.40: more transactions arrived by fetch before gossip.
   - At 2 TPS the padded cell used 100 more CPU-seconds per validator than the control, of which 7.8 s was spin.
5. **The transmission checksum dominates that per-byte cost** *(measured profile, inferred cause)*.
   - A 60 s `perf` profile of validator 0 in both profiled cells puts 37 to 38% of samples in `hash_sha3_256`, `to_bits_le`, `write_bits_le` and Keccak, all reached from `Data::to_checksum`. Another 7 to 9% is `memmove`, about 15% is kernel, and RocksDB's XXH3 about 1.5%. The spin and proof verification are under 2%.
   - `to_checksum` expands the transaction into a `Vec<bool>` (8 bytes per input byte) and hashes it. The code has 8 to 10 production call sites for a transaction's checksum: consensus inbound, the worker, the primary's proposal and certificate checks, the ledger service, the VM's cache key, and the ledger's block checks *(counted in code; calls per transaction were not measured)*.
   - `hash_sha3_256` turns the bits back into bytes before hashing, so a byte-level implementation gives the same checksum *(inferred from code)*. That makes the fix a local change, not a consensus one, and it should come before any per-byte limit is read off a devnet.
6. **The router's frame cap stalls sync, as predicted** *(measured)*.
   - With the default 128 MiB frame, the late client asked for blocks 36 to 40 (196 MB together). Each response broke the connection on read, the client moved to the next validator, and it stayed at height 35 for the rest of the run, 4 minutes *(measured)*. That the cause is the frame-length check on read is inferred: 196 MB exceeds 134 MB (128 MiB), and the disconnects are on read.
   - Validator 0 sent 2.75 GB of `BlockResponse` serving those failed attempts.
   - With 256 MiB, the late clients synced, but only because they kept close to the tip and asked for a few blocks at a time.
   - **With 512 MiB, a client that joined after the load stalled too** *(measured)*. It stopped at height 40; blocks 41 to 45 are 563 MB (537 MiB) together.
   - Caveat: blocks this large come from the commit path falling behind and bunching transactions, which is mostly the checksum cost (finding 5). A healthy network at 10 MB/s and 2 s blocks would make 20 MB blocks, 100 MB per 5. But any frame is exceeded once blocks bunch, so byte-aware chunking, not a bigger frame, removes the limit.
7. **Fee proofs are verified about twice per transaction per validator** *(measured)*: for example, 1,228 fee against 616 execution verifications on validator 0 at 5 TPS. See [Verification time](#verification-time).
8. **Gossip amplification rises with size** *(measured)*.
   - Validators received each transaction 1.1 times in the control cells and 1.5 to 1.8 times in the padded ones. With large transactions, more arrive by transmission fetch before gossip delivers them, so validators get both copies.
   - In bytes, at 5 TPS, validator 0 took in 1.08 GB (604 MB router, 474 MB gateway) for 600 MB of distinct transactions, and sent 0.74 GB.
   - The client, which relays REST submissions to validators, sent 1.9 GB of `UnconfirmedTransaction` for 600 MB of distinct transactions.

**For the model** *(inferred)*:
- On this hardware today's per-byte handling costs roughly 0.4 to 0.6 CPU-seconds per MB per validator, before the checksum fix. At the design load of 50 TPS × 1 MB, that is 20 to 30 cores per validator: a limit before bandwidth, until the checksum is fixed.
- Re-measure after fixing it. The local devnet cannot speak to links; the AWS runs must.

## Deviations from the plan and the brief

- The plan names a `test_network` feature; the feature that exists, and was used, is `dev-network`.
- The fee exemption is compiled in for `dev-network`, not set from the environment, so nodes cannot disagree about it.
- Every build of this branch parses proof version 2 (it is not behind a setting); unpadded proofs are written exactly as today.
- Distinct receipts are counted over a window of the last 100,000 IDs, not forever.
- Metrics were scraped once at the end of each cell, not as time series; gauges such as commit lag and mempool size are end-of-run snapshots.
- Not run locally: a validator restart (cold cache), CDN sync (which does not verify proofs), 40 validators, link limits, and 25 or 50 TPS.
- The 256 MiB frame was used but not stressed: in its cells the late client stayed near the tip. 128 and 512 MiB were stressed, and both stalled.

## Limitations and open problems

- **The checksum cost hides the effects under study.** Until `Data::to_checksum` hashes bytes directly, per-byte CPU at 10 MB/s, not bandwidth or verification, limits a validator. Fixing it is a small local change, but it touches snarkVM code that every node runs, so it is left for a separate change and re-measurement.
- **One host and loopback.** The local runs say nothing about links, and all nodes share one machine's memory bandwidth.
- **Small samples.** One run per cell, except three at 10 TPS padded, which differed widely.
- **Padding is not a real proof.** It costs bytes and, with `field`, a canonical-field check per 32 bytes; a real verifier's work per byte would differ, which is what the spin stands in for.
- **The spin runs on whichever thread verifies.** It models CPU time, not a real verifier's parallelism or memory traffic.
- **A rejected execution loses its execution proof.** `measure` counts rejections; none happened here.
