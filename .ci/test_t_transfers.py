#!/usr/bin/env python3
"""Exercise both transparent account schemes against a running network-1 dev ledger."""

import argparse
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen


ACTIVATION_HEIGHT = 28


def request(url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    with urlopen(Request(url, data, {"Content-Type": "application/json"}), timeout=60 if payload is None else 15) as response:
        return json.load(response)


def wait_for(description, read, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = read()
        if value is not None:
            return value
        time.sleep(1)
    raise TimeoutError(description)


def confirmed(api, tx_id):
    try:
        return request(f"{api}/transaction/confirmed/{tx_id}?metadata=true")
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def verify_checkpoints(apis, heights, timeout, confirmations=None):
    heights = sorted(set(heights))
    tip = heights[-1]
    checkpoints = {}
    for api in apis:
        wait_for(
            f"{api} to commit height {tip}",
            lambda: True if request(api + "/block/height/latest") >= tip else None,
            timeout,
        )
        blocks = {}
        for height in heights:
            block = request(f"{api}/block/{height}")
            header = block["header"]
            if header["metadata"]["height"] != height:
                raise ValueError(f"{api} returned the wrong block for height {height}")
            checkpoint = {
                "block_hash": block["block_hash"],
                "state_root": request(f"{api}/stateRoot/{height}"),
                "finalize_root": header["finalize_root"],
            }
            if any(not isinstance(value, str) or not value for value in checkpoint.values()):
                raise ValueError(f"{api} returned incomplete commitments at height {height}: {checkpoint}")
            expected = checkpoints.setdefault(height, checkpoint)
            if checkpoint != expected:
                raise ValueError(f"{api} differs from {apis[0]} at height {height}: {checkpoint} != {expected}")
            blocks[height] = block

        for tx_id, expected in (confirmations or {}).items():
            height = expected["block_height"]
            actual = confirmed(api, tx_id)
            if actual != expected:
                raise ValueError(f"{api} returned a different confirmation for {tx_id} at height {height}")
            block = blocks[height]
            if block["block_hash"] != actual["block_hash"] or actual["transaction"] not in block["transactions"]:
                raise ValueError(f"{api} confirmation for {tx_id} does not match block {height}")
    return checkpoints


def mapping_key(address):
    if not address.startswith("aleo1") or len(address) not in (63, 115):
        raise ValueError("Expected an Aleo public address")
    return "credits.aleo", address


def balances(api, addresses, timeout):
    def snapshot():
        height = request(api + "/block/height/latest")
        result = {}
        for address in addresses:
            program, key = mapping_key(address)
            entry = request(f"{api}/program/{program}/mapping/account/{quote(key, safe='')}?metadata=true")
            if entry["height"] != height:
                return None
            balance = entry["data"]
            if balance is not None and not re.fullmatch(r"[0-9]+u64", balance):
                raise ValueError(f"Invalid balance for {address}")
            result[address] = 0 if balance is None else int(balance[:-3])
        if request(api + "/block/height/latest") == height:
            return height, result
        return None
    return wait_for("read all three balances at a common height", snapshot, timeout)


def credits_call(transaction):
    """Decode the signed edition-zero credits call using the program's input order."""
    body = transaction["proofless_execution"]["body"]
    if (transaction["type"], body["program"], body["edition"]) != ("proofless_execution", "credits.aleo", 0):
        raise ValueError("Unexpected proof-less program or edition")
    names = {
        "transfer_public": ("recipient", "amount"),
        "bond_public": ("validator", "withdrawal", "amount"),
        "bond_validator": ("withdrawal", "amount", "commission"),
        "unbond_public": ("staker", "amount"),
        "claim_unbond_public": ("staker",),
        "set_validator_state": ("is_open",),
    }[body["function"]]
    if len(names) != len(body["inputs"]):
        raise ValueError("Wrong credits input count")
    fields = {}
    for name, value in zip(names, body["inputs"]):
        if name in ("amount", "commission"):
            suffix = "u64" if name == "amount" else "u8"
            if not re.fullmatch(r"(0|[1-9][0-9]*)" + suffix, value):
                raise ValueError(f"Invalid {name} literal")
            value = int(value[:-len(suffix)])
        elif name == "is_open":
            value = {"true": True, "false": False}[value]
        fields[name] = value
    return {**body, **fields}


def confirmation_details(tx_id, receipt):
    body = credits_call(receipt["transaction"]["transaction"])
    return {
        "id": tx_id, "block_height": receipt["block_height"], "block_hash": receipt["block_hash"],
        "sender": body["signer"], "recipient": body["recipient"], "amount_microcredits": body["amount"],
        "base_fee_microcredits": body["base_fee"], "priority_fee_microcredits": body["priority_fee"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default="http://127.0.0.1:3030")
    parser.add_argument("--observer", action="append", default=[], help="additional node REST base URL (repeatable)")
    parser.add_argument("--snarkos", default="snarkos")
    parser.add_argument("--legacy-key", type=Path, required=True, help="funded dev account private-key file")
    parser.add_argument("--p521-key", type=Path, required=True, help="66-byte P-521 scalar in hex")
    parser.add_argument("--ml-dsa-key", type=Path, required=True, help="32-byte ML-DSA-65 seed in hex")
    parser.add_argument("--timeout", type=int, default=120, help="seconds to wait for a confirmation or checkpoint")
    parser.add_argument("--check-rejection", action="store_true", help="check an overspend that pays only its fee")
    options = parser.parse_args()
    endpoints = list(dict.fromkeys(endpoint.rstrip("/") for endpoint in [options.endpoint, *options.observer]))
    apis = [endpoint + "/v2/testnet" for endpoint in endpoints]
    api = apis[0]
    broadcast = api + "/transaction/broadcast?check_transaction=true"
    keys = {"legacy": options.legacy_key, "p521": options.p521_key, "ml-dsa-65": options.ml_dsa_key}

    def cli(command, scheme, *args):
        return subprocess.check_output([
            options.snarkos, "developer", command, "--noupdater", "--network", "1", "--scheme", scheme,
            "--private-key-file", str(keys[scheme]), *args,
        ], text=True, timeout=options.timeout + 20).strip()

    def signed_transfer(scheme, recipient, amount, path):
        cli("transfer-public", scheme, "--recipient", recipient, "--amount", str(amount),
            "--endpoint", options.endpoint, "--store", str(path), "--store-format", "string")
        return json.loads(path.read_text())

    addresses = {}
    for scheme in keys:
        result = cli("derive-public-address", scheme)
        matches = re.findall(r"\baleo(?:t)?1[023456789acdefghjklmnpqrstuvwxyz]+\b", result)
        if len(matches) != 1:
            raise ValueError(f"Expected one derived {scheme} address")
        addresses[scheme] = matches[0]
    if len(set(addresses.values())) != len(addresses):
        raise ValueError("Expected three distinct accounts")
    mappings = request(api + "/program/credits.aleo/mappings")
    if not {"account", "bonded", "unbonding", "committee", "delegated", "withdraw", "metadata"} <= set(mappings or []):
        raise RuntimeError("Missing shared credits mappings")
    activation = verify_checkpoints(apis, range(ACTIVATION_HEIGHT - 1, ACTIVATION_HEIGHT + 2), options.timeout)
    print(json.dumps({"activation_height": ACTIVATION_HEIGHT, "checkpoints": activation, "endpoints": endpoints}))

    with tempfile.TemporaryDirectory() as tmp_dir:
        for payer, receiver in [("p521", "ml-dsa-65"), ("ml-dsa-65", "p521")]:
            start_height, starting_balances = balances(api, addresses.values(), options.timeout)
            expected = starting_balances.copy()
            receipts = {}
            for sender, recipient, amount in [
                ("legacy", payer, 100_000_000), (payer, receiver, 10_000_000),
            ]:
                if not receipts:
                    tx = signed_transfer(sender, addresses[recipient], amount, Path(tmp_dir) / f"{payer}-deposit.json")
                    tx_id = tx["id"]
                    if request(broadcast, tx) != tx_id:
                        raise ValueError("Broadcast returned a different intent ID")
                else:
                    args = ("--recipient", addresses[recipient], "--amount", str(amount), "--endpoint", options.endpoint)
                    output = cli("transfer-public", sender, *args, "--broadcast", "--wait", "--timeout", str(options.timeout))
                    ids = set(re.findall(r"\bat1[023456789acdefghjklmnpqrstuvwxyz]+\b", output))
                    if len(ids) != 1:
                        raise ValueError("Expected one confirmed transaction ID from the CLI")
                    tx_id = ids.pop()
                receipt = wait_for(tx_id, lambda: confirmed(api, tx_id), options.timeout)
                confirmation = receipt["transaction"]
                transaction = confirmation["transaction"]
                if confirmation["status"] != "accepted" or transaction["id"] != tx_id:
                    raise ValueError(f"Incorrect confirmation for {tx_id}")
                if not receipts and transaction != tx:
                    raise ValueError("Confirmed deposit differs from the signed transaction")
                body = credits_call(transaction)
                if (body["signer"], body["recipient"], body["amount"]) != (addresses[sender], addresses[recipient], amount):
                    raise ValueError("Confirmed payment differs from the requested transfer")
                expected[addresses[sender]] -= amount + body["base_fee"] + body["priority_fee"]
                expected[addresses[recipient]] += amount
                receipts[tx_id] = receipt
                if len(receipts) == 1:
                    # Resubmit exactly the same deposit before checking the outgoing payments.
                    try:
                        duplicate_id = request(broadcast, tx)
                    except HTTPError as exc:
                        if exc.code not in (400, 409, 422):
                            raise
                    else:
                        if duplicate_id != tx_id:
                            raise ValueError("Rebroadcast returned a second intent ID")
            end_height, actual = balances(api, addresses.values(), options.timeout)
            if actual != expected:
                raise ValueError(f"Balance mismatch at height {end_height}: expected {expected}, observed {actual}")
            confirmations = []
            heights = {end_height}
            for tx_id, receipt in receipts.items():
                height = receipt["block_height"]
                if not start_height < height <= end_height:
                    raise ValueError(f"Confirmation for {tx_id} at height {height} is outside the scheme run")
                heights.add(height)
                confirmations.append(confirmation_details(tx_id, receipt))
            checkpoints = verify_checkpoints(apis, heights, options.timeout, receipts)
            print(json.dumps({"payer_scheme": payer, "start_height": start_height, "end_height": end_height,
                              "confirmed": list(receipts), "confirmations": confirmations, "checkpoints": checkpoints,
                              "starting_balances_microcredits": starting_balances, "balances_microcredits": actual}))

        if options.check_rejection:
            payer = "ml-dsa-65"
            signer, recipient = addresses[payer], addresses["p521"]
            start_height, starting_balances = balances(api, addresses.values(), options.timeout)
            amount = starting_balances[signer] + 1
            tx = signed_transfer(payer, recipient, amount, Path(tmp_dir) / "overspend.json")
            tx_id = tx["id"]
            body = credits_call(tx)
            if (body["signer"], body["recipient"], body["amount"]) != (signer, recipient, amount):
                raise ValueError("Signed transaction differs from the requested overspend")
            fee = body["base_fee"] + body["priority_fee"]
            if not 0 < fee <= starting_balances[signer]:
                raise ValueError(f"Payer cannot cover the overspend transaction fee of {fee} microcredits")
            if request(broadcast, tx) != tx_id:
                raise ValueError("Broadcast returned a different overspend intent ID")

            receipt = wait_for(tx_id, lambda: confirmed(api, tx_id), options.timeout)
            confirmation = receipt["transaction"]
            if (confirmation["status"], confirmation["type"]) != ("rejected", "proofless_execution"):
                raise ValueError(f"Expected a rejected built-in receipt for {tx_id}")
            if confirmation["transaction"] != tx:
                raise ValueError(f"Rejected receipt does not preserve the original signed intent {tx_id}")
            finalize = confirmation["finalize"]
            if len(finalize) != 1 or finalize[0]["type"] != "update_key_value":
                raise ValueError(f"Expected exactly one fee balance update for {tx_id}")

            height = receipt["block_height"]
            end_height, actual = balances(api, addresses.values(), options.timeout)
            if not start_height < height <= end_height:
                raise ValueError(f"Rejection for {tx_id} at height {height} is outside the overspend run")
            expected = starting_balances.copy()
            expected[signer] -= fee
            if actual != expected:
                raise ValueError(f"Fee-only balance mismatch at height {end_height}: expected {expected}, observed {actual}")
            checkpoints = verify_checkpoints(apis, {height, end_height}, options.timeout, {tx_id: receipt})
            print(json.dumps({"case": "fee_only_rejection", "payer_scheme": payer, "status": confirmation["status"],
                              "rejected": tx_id, "start_height": start_height, "end_height": end_height,
                              "confirmation": confirmation_details(tx_id, receipt), "finalize_operations": finalize,
                              "checkpoints": checkpoints, "starting_balances_microcredits": starting_balances,
                              "balances_microcredits": actual}))


if __name__ == "__main__":
    main()
