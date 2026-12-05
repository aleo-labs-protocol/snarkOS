# The `mainnet` branch is no longer updated

snarkOS now develops on the [`staging`](https://github.com/aleo-labs-protocol/snarkOS/tree/staging) branch and makes each release on a `release/vX.Y` branch. See [BRANCHING_AND_RELEASING.md](https://github.com/aleo-labs-protocol/snarkOS/blob/staging/BRANCHING_AND_RELEASING.md).

To build what runs on mainnet, check out its latest release tag. In a clone of this repository, run:

```
git fetch origin staging && git show FETCH_HEAD:scripts/checkout-latest-release.sh | bash -s mainnet
```

The script needs `curl` and `jq`. It leaves git on a detached HEAD at the release tag. That checkout contains the script, so rerun `./scripts/checkout-latest-release.sh mainnet` to update to a new release.

The last code on this branch is at [`1555d308da`](https://github.com/aleo-labs-protocol/snarkOS/tree/1555d308da565eae4d1f4206cff4a42bd5bac505), which is `v4.13.1`.
