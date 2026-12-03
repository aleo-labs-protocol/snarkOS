# snarkos-node-rest

[![Crates.io](https://img.shields.io/crates/v/snarkos-node-rest.svg?color=neon)](https://crates.io/crates/snarkos-node-rest)
[![Authors](https://img.shields.io/badge/authors-Aleo-orange.svg)](https://aleo.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)

The `snarkos-node-rest` crate provides a REST API for the `snarkos` node.

REST responses support gzip compression when the client sends `Accept-Encoding: gzip`.
Responses smaller than 32 bytes are not compressed.

The v1 API and the unversioned routes are deprecated. See [Migrating from the v1 REST API to v2](./MIGRATING_TO_V2.md).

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
