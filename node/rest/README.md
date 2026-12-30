# snarkos-node-rest

[![Crates.io](https://img.shields.io/crates/v/snarkos-node-rest.svg?color=neon)](https://crates.io/crates/snarkos-node-rest)
[![Authors](https://img.shields.io/badge/authors-Aleo-orange.svg)](https://aleo.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)

The `snarkos-node-rest` crate provides a REST API for the `snarkos` node.

REST responses support gzip compression when the client sends `Accept-Encoding: gzip`.
Responses smaller than 32 bytes are not compressed.

The v1 API and the unversioned routes are deprecated. See [Migrating from the v1 REST API to v2](./MIGRATING_TO_V2.md).

## Transaction broadcast

`POST /v2/{network}/transaction/broadcast` checks the transaction's fee against this node's state, then admits or relays the transaction. A transaction without a fee gets the full check. A validator's BFT worker checks every transaction in full before the transaction can enter a batch.

A 2xx means that this node took custody of the transaction. The `x-snarkos-admission` header says how:

| Header | Node | Meaning |
|---|---|---|
| `mempool` | validator | The transaction is in this node's memory pool. The node relays it once its BFT worker has checked it in full. |
| `already_queued` | validator | The transaction was already in this node's memory pool, or on its way to a batch. |
| `relayed` | client | The node wrote the transaction to at least one peer, validators first. |
| `in_ledger` | any | A block already accepted the transaction. The node did nothing. |

A 2xx does not promise that a block will include the transaction. A validator can still drop it, for example when its memory pool fills.

An error carries a `code` in its JSON body:

| Status | `code` | Meaning | What the caller does |
|---|---|---|---|
| 400 | `malformed_body`, `too_large` | The body is not JSON, or the transaction is too large. | Fix the request. |
| 409 | `already_rejected`, `already_aborted` | A block rejected or aborted the transaction. A rejected transaction paid its fee. | Do not resend it. |
| 422 | `invalid_transaction` | The JSON is not a transaction, the fee is invalid, or a transaction without a fee failed the full check. It is also the answer when this node still does not know the transaction's global state root after waiting 5 s, and, without a wait, when a root of the transaction is of a kind that the next block does not accept. | Do not resend it unchanged. |
| 422 | `deployments_frozen` | The transaction is a deployment, and validators have voted to freeze deployments. The message says the block at which the freeze ends. | Create the deployment transaction again from that block, and send the new one. |
| 422 | `proofs_disabled` | The transaction carries a proof (it is a deployment, an execution or a fee transaction), and validators have voted to disable the `varuna` proof system. Every proof is a `varuna` proof. This state has no end height. A built-in transaction is not refused. | Send the transaction again after validators vote to enable `varuna`. Read `/program/aleo_protocol_controls.aleo/mapping/freeze/1u8`, the switch of `varuna`, before you prove a transaction. |
| 429 | `verification_busy` | Too many broadcasts wait for a check on this node. | Retry later. |
| 429 | `payer_pending` | An account signature authorizes the fee (a signed execution, or a `fee_public` with a signature in place of a proof), and the payer has another such transaction pending on this node. The message gives the ID of the pending transaction. | Retry after `Retry-After`, once the other transaction settles or expires. |
| 429 | none | The per-IP rate limit. | Retry after `Retry-After`. |
| 503 | `pool_full` | The memory pool is full, and the priority fee is too low to evict another transaction. | Retry after `Retry-After`, or resubmit with a higher priority fee. |
| 503 | `no_peers` | This client could not send the transaction to any peer. | Retry later, or use another node. |
| 503 | `node_syncing` | The node is behind, and the check failed. | Retry later, or use another node. |
| 503 | `commitments_tree_behind` | The node is still building its record commitments tree, and cannot look up a root of the transaction. | Retry later, or use another node. |

The `check_transaction=true` query parameter changes one thing only: a node outside sync leniency answers 203 instead of 200. The route checks every transaction, with or without the parameter.

### Migrating callers

Before this behaviour, a client node answered 200 to almost every transaction, and a validator answered 500 to most rejections. Neither checked a transaction unless the caller set `check_transaction=true`.

- A caller that follows HTTP conventions needs no change. It does not resend after a 4xx, backs off after a 429, and retries a 503 after `Retry-After`.
- A caller that treats a 4xx like a 5xx keeps working. It now sees an error where a node used to answer 200, and retries until its own limit.
- A caller that treats any non-2xx as final reports a failure where it used to report success. Apart from 429 and 503, the transaction in those cases would not have landed.
- Resubmitting a transaction is safe. A resubmission gets the transaction's current state, for example 200 `in_ledger`, or 409 once a block has rejected it.
- The deprecated v1 routes answer every error with 500 and a plain-text message, without `code` or `Retry-After`. A 2xx carries the `x-snarkos-admission` header on v1 too.

## Program mapping history

Run a client with `--history-programs=shield_swap.aleo` to record per-key history for that program after each committed block.
Use a comma-separated list or repeat the flag to select more programs:

```sh
snarkos start --client --history-programs=shield_swap.aleo,shield_swap_router.aleo
```

Use `--archival` instead to record mapping history for all programs, including new deployments:

```sh
snarkos start --client --archival
```

With `--history-programs`, dependencies must be selected explicitly. `--archival` includes them automatically.
These modes are mutually exclusive. Both work without `--history-json` and can be combined with it to also write the legacy credits snapshots.
Neither can be combined with `--history-compat-mode`.
The ledger stores the recording mode and selected programs. You can add coverage on restart.
To stop recording previously covered programs, restart with `--allow-history-change`.
The same flag is required for the first validator start on a ledger where history recording is enabled. Later validator restarts keep the accepted setting.
The node rejects a coverage drop without that flag. It warns about changed settings and when new coverage begins.
Existing ranges remain available. Missing blocks are not backfilled.

Key versions and deletion markers are stored in the ledger RocksDB database. At startup, the client copies current mapping state at the ledger tip in bounded batches before importing more blocks. Later blocks extend that coverage. Older blocks remain unavailable unless already recorded. To serve full history, replay from genesis or a checkpoint that already contains history.

Enabling `--history-programs` or `--archival` raises the ledger storage schema to V2. Builds that do not support V2 cannot open that ledger. `snarkos clean --history` removes history data and recording metadata but keeps the schema version. Keep a backup from before enabling history if you need to return to an older build.

Read history through `/v2/mainnet`:

```text
GET /program/{program}/mapping/{mapping}/{key}/history/{height}
GET /program/{program}/mapping/{mapping}/history/{height}?keys=key1&keys=key2
GET /program/{program}/mapping/{mapping}/history/{height}/all?after=key&limit=n
GET /program/{program}/history/ranges
```

For batch queries, repeat `keys` once per key and percent-encode each value. Commas inside array and struct keys are part of that key. History compatibility mode keeps its comma-separated key format.

A missing key in covered history returns `null`. Missing coverage or mapping returns `404`.
The ranges route returns inclusive `[start, end]` pairs in height order, or `[]` when no history exists.
For history recorded at blocks 1 through 10 and 500 through 1000, it returns `[[1,10],[500,1000]]`.
A key-history query for blocks 11 through 499 returns `404`.
The `all` route returns one page of a mapping at a height, as `{"entries":[{"key":"...","value":"..."}],"next":"..."}`.
A page visits up to `limit` keys in stored key order. The default and the maximum are 1024.
A key with no value at that height adds no entry, so a page can hold fewer than `limit` entries.
Pass `next` as `after` to read the next page. `next` is `null` after the last page.
Percent-encode `next` when you pass it as `after`. The key of a struct or an array holds spaces, line breaks, braces and commas.
A malformed or repeated `limit` or `after` returns `422`.
This mode does not evaluate historical views or expose state between transactions in the same block.
