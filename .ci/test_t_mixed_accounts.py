#!/usr/bin/env python3
"""Exercise legacy, P-521 and ML-DSA-65 transfers and co-delegation on four dev validators."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from test_t_staking import field, integer, require
from test_t_transfers import credits_call, balances, confirmed, mapping_key, request, verify_checkpoints, wait_for


CREDIT = 1_000_000
DELEGATION = 5_000_000 * CREDIT
SCHEMES = {"legacy": "legacy", "p521": "p521", "ml": "ml-dsa-65",
           "p521_peer": "p521", "ml_peer": "ml-dsa-65"}
TAGS = {"legacy": 0, "ml-dsa-65": 1, "p521": 2}


class MixedAccounts:
    def __init__(self, args):
        self.args = args
        self.apis = [url.rstrip("/") + "/v2/testnet" for url in args.endpoint]
        self.api = self.apis[0]
        self.addresses = {}
        for role in SCHEMES:
            output = self.cli(role, "derive-public-address")
            address, = re.findall(r"\baleo(?:t)?1[023456789acdefghjklmnpqrstuvwxyz]+\b", output)
            self.addresses[role] = address
        committee = request(self.api + "/committee/latest")
        self.addresses["legacy_peer"] = next(a for a in committee["members"]
                                             if len(a) == 63 and a.startswith("aleo1") and a != self.addresses["legacy"])
        require(len(set(self.addresses.values())) == 6, "Supply distinct keys for all fixture accounts")
        self.receipts = {}
        self.report = {"genesis": request(self.api + "/block/0")["block_hash"], "accounts": self.addresses, "calls": {}}
        self.expected = balances(self.api, self.addresses.values(), 120)[1]

    def cli(self, role, command, *options):
        args = [self.args.snarkos, "developer", command, "--noupdater", "--network", "1",
                "--private-key-file", str(getattr(self.args, role + "_key"))]
        if command != "execute":
            args += ["--scheme", SCHEMES[role]]
        return subprocess.check_output([*args, *options], text=True, timeout=240)

    def sign(self, role, command, *options):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "transaction.json"
            self.cli(role, command, "--endpoint", self.args.endpoint[0], "--store", str(path),
                     "--store-format", "string", *options)
            tx = json.loads(path.read_text())
        if command != "execute":
            authorization = tx["proofless_execution"]["authorization"]
            tag = authorization[66] if authorization[0] == 1 else authorization[0]
            require(credits_call(tx)["signer"] == self.addresses[role]
                    and tag == TAGS[SCHEMES[role]], f"Wrong signer or scheme for {role}")
        return tx

    def transfer(self, sender, recipient, amount):
        address = self.addresses[recipient]
        if sender == "legacy" and recipient == "legacy_peer":
            tx = self.sign(sender, "execute", "credits.aleo", "transfer_public", address, f"{amount}u64")
            transition, = tx["execution"]["transitions"]
            require((transition["program"], transition["function"]) == ("credits.aleo", "transfer_public")
                    and [i["value"] for i in transition["inputs"]] == [address, f"{amount}u64"], "Wrong legacy payment")
        else:
            tx = self.sign(sender, "transfer-public", "--recipient", address, "--amount", str(amount))
            body = credits_call(tx)
            require((body["recipient"], body["amount"]) == (address, amount), "Wrong proof-less payment")
        return tx

    def broadcast(self, tx):
        require(request(self.api + "/transaction/broadcast?check_transaction=true", tx) == tx["id"],
                "Unexpected broadcast ID")

    def record(self, label, sender, tx, status, debit=0, recipient=None):
        txid = tx["id"]
        receipt = wait_for(txid, lambda: confirmed(self.api, txid), 180)
        confirmation = receipt["transaction"]
        require(confirmation["transaction"] == tx and confirmation["status"] == status, f"Wrong receipt for {label}")
        if status == "rejected":
            require([op["type"] for op in confirmation["finalize"]] == ["update_key_value"], "Expected fee only")
        if tx["type"] == "execute":
            public_fee = tx["fee"]["transition"]
            require(public_fee["function"] == "fee_public", "Expected a public fee")
            fee = sum(integer(i["value"], "u64") for i in public_fee["inputs"][:2])
        else:
            body = credits_call(tx)
            fee = body["base_fee"] + body["priority_fee"]
        self.expected[self.addresses[sender]] -= fee + debit
        if recipient is not None:
            self.expected[self.addresses[recipient]] += debit
        require(label not in self.report["calls"] and txid not in self.receipts and fee > 0, "Invalid call or fee")
        self.receipts[txid] = receipt
        height = receipt["block_height"]
        self.report["calls"][label] = {"id": txid, "height": height, "status": status, "signer": sender,
                                      "recipient": recipient, "debit_microcredits": debit, "fee_microcredits": fee}
        print(label, status, height, flush=True)
        return height

    def pay(self, sender, recipient, amount, status="accepted"):
        tx = self.transfer(sender, recipient, amount)
        self.broadcast(tx)
        self.record(f"{sender}_to_{recipient}_{status}", sender, tx, status,
                    amount if status == "accepted" else 0, recipient)

    def all_balances(self):
        for api in self.apis:
            height, observed = balances(api, self.addresses.values(), 120)
            require(observed == self.expected, f"Wrong liquid balances on {api} at height {height}")
        self.report["balances_microcredits"] = dict(self.expected)

    def payments(self):
        # Different key holders on the diagonal exercise each scheme's ordinary transfer path.
        for sender, recipient, amount in [
            ("legacy", "legacy_peer", CREDIT), ("legacy", "p521", DELEGATION + 1_000 * CREDIT),
            ("legacy", "ml", DELEGATION + 1_000 * CREDIT), ("p521", "p521_peer", 100 * CREDIT),
            ("p521", "ml", CREDIT), ("p521", "legacy", CREDIT), ("ml", "ml_peer", 200 * CREDIT),
            ("ml", "p521", CREDIT), ("ml", "legacy", CREDIT),
        ]:
            self.pay(sender, recipient, amount)
        for sender in ("p521", "ml"):
            self.pay(sender, "legacy", self.expected[self.addresses[sender]] + 1, "rejected")
        self.all_balances()

    def mixed_block(self):
        pairs = [("legacy", "p521"), ("p521", "ml"), ("ml", "legacy")]
        # Block production proceeds independently of REST ingress. Account for every submitted attempt.
        for attempt in range(1, 6):
            txs = [self.transfer(s, r, CREDIT) for s, r in pairs]
            with ThreadPoolExecutor(max_workers=3) as pool:
                list(pool.map(self.broadcast, txs))
            heights = [self.record(f"mixed_{attempt}_{s}", s, tx, "accepted", CREDIT, r)
                       for (s, r), tx in zip(pairs, txs)]
            if len(set(heights)) == 1:
                self.report["three_scheme_block"] = heights[0]
                self.all_balances()
                return
        raise ValueError("No block contained all three authorization schemes")

    def stake(self):
        validator = self.addresses["ml_peer"]
        for role in ("p521", "ml"):
            tx = self.sign(role, "stake-public", "bond-public", "--validator", validator,
                           "--withdrawal", self.addresses[role], "--amount", str(DELEGATION))
            self.broadcast(tx)
            self.record(f"delegate_{role}", role, tx, "accepted", DELEGATION)
        tx = self.sign("ml_peer", "stake-public", "bond-validator", "--withdrawal", self.addresses["p521_peer"],
                       "--amount", str(100 * CREDIT), "--commission", "0")
        self.broadcast(tx)
        height = self.record("register_ml", "ml_peer", tx, "accepted", 100 * CREDIT)
        roster = request(f"{self.api}/committee/{height}")
        require(len(roster["members"]) == 5 and roster["members"][validator][0] >= 2 * DELEGATION + 100 * CREDIT,
                "Wrong mixed committee or stake weight")
        for api in self.apis:
            wait_for("registration block", lambda: request(api + "/block/height/latest") >= height or None, 120)
            require(request(f"{api}/committee/{height}") == roster, "Historical committee mismatch")
            for role in ("p521", "ml"):
                program, key = mapping_key(self.addresses[role])
                row = request(f"{api}/program/{program}/mapping/bonded/{quote(key, safe='')}")
                require(field(row, "microcredits", "u64") >= DELEGATION and
                        "".join(mapping_key(validator)[1].split()) in "".join(row.split()), "Wrong delegator bond")
        self.report["committee"] = {"height": height, "id": roster["id"], "weight_microcredits": roster["members"][validator][0]}
        self.all_balances()

    def run(self):
        self.payments()
        self.mixed_block()
        self.stake()
        heights = [r["block_height"] for r in self.receipts.values()]
        self.report["checkpoints"] = verify_checkpoints(self.apis, heights, 180, self.receipts)
        with self.args.evidence.open("x") as out:
            json.dump(self.report, out, indent=2)
            out.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snarkos", default="snarkos")
    parser.add_argument("--endpoint", action="append", required=True, help="REST base URL of each validator")
    parser.add_argument("--evidence", type=Path, required=True, help="new output JSON file")
    for role in SCHEMES:
        parser.add_argument("--" + role.replace("_", "-") + "-key", required=True, type=Path)
    args = parser.parse_args()
    require(len(set(args.endpoint)) == len(args.endpoint) == 4, "Supply four distinct dev validator endpoints")
    require(not args.evidence.exists(), "Use a new evidence path")
    MixedAccounts(args).run()
