# The `testnet` branch is no longer updated

snarkOS now develops on the [`staging`](https://github.com/aleo-labs-protocol/snarkOS/tree/staging) branch and makes each release on a `release/vX.Y` branch. See [BRANCHING_AND_RELEASING.md](https://github.com/aleo-labs-protocol/snarkOS/blob/staging/BRANCHING_AND_RELEASING.md).

To build what runs on testnet, check out its latest release tag. In a clone of this repository, run:

```
git fetch origin staging && git show FETCH_HEAD:scripts/checkout-latest-release.sh | bash -s testnet
```

The script needs `curl` and `jq`. It leaves git on a detached HEAD at the release tag. That checkout contains the script, so rerun `./scripts/checkout-latest-release.sh testnet` to update to a new release.

The last code on this branch is at [`44d2defb5c`](https://github.com/aleo-labs-protocol/snarkOS/tree/44d2defb5c9d5e9e8c1135648b94bbce20f68fc2), which is `testnet-v4.13.1`.
