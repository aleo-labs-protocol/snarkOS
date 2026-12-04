# The `canary` branch is no longer updated

The Canary network no longer runs, and snarkOS no longer supports it.

snarkOS now develops on the [`staging`](https://github.com/aleo-labs-protocol/snarkOS/tree/staging) branch and makes each release on a `release/vX.Y` branch. See [BRANCHING_AND_RELEASING.md](https://github.com/aleo-labs-protocol/snarkOS/blob/staging/BRANCHING_AND_RELEASING.md).

To build what runs on mainnet or testnet, check out its latest release tag. In a clone of this repository, run one of:

```
git fetch origin staging && git show FETCH_HEAD:scripts/checkout-latest-release.sh | bash -s mainnet
git fetch origin staging && git show FETCH_HEAD:scripts/checkout-latest-release.sh | bash -s testnet
```

The script needs `curl` and `jq`. It leaves git on a detached HEAD at the release tag.

The last code on this branch is at [`bf6e3f10cc`](https://github.com/aleo-labs-protocol/snarkOS/tree/bf6e3f10ccac893ac412ecc6a6e9408f49542e3e), which is `canary-v4.7.0`.
