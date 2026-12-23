#!/usr/bin/env python3
"""Exercise V25 on four dev validators and two clients, using a fresh network-1 ledger."""

import argparse
import json
import os
import re
import secrets
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_t_staking import DELAY, field, integer, require
from test_t_transfers import balances, confirmed, request, wait_for
from test_t_validator_handoff import APIS, CREDIT, ENDPOINTS, Handoff, NODES, ROLES, scheme


def create_keys(args):
    args.keys.mkdir(mode=0o700)
    for i in NODES:
        for role in ROLES:
            path = args.keys / f"{role}-{i}"
            if role == "legacy":
                path.symlink_to((args.genesis_keys / path.name).resolve(strict=True))
            elif scheme(role, i) == "ml-dsa-65":
                path.write_text(secrets.token_hex(32))
            else:
                path.write_text("0000" + secrets.token_hex(64))
    account = subprocess.check_output([args.snarkos, "account", "new", "--network", "1", "--noupdater"], text=True)
    secret, = re.findall(r"APrivateKey1[a-zA-Z0-9]+", account)
    (args.keys / "legacy-4").write_text(secret)
    (args.keys / "delegator-4").write_text(secrets.token_hex(32))


class Migration(Handoff):
    def __init__(self, args):
        super().__init__(args)
        self.live_peers = list(range(len(APIS)))
        self.owner = ("legacy", 4)
        self.keys[self.owner] = args.keys / "legacy-4"
        self.delegator, = re.findall(r"\baleo1[a-z0-9]{58}\b", self.cli("derive-public-address", self.owner))
        self.addresses[self.owner] = self.report["accounts"]["legacy-4"] = self.delegator
        self.successor = ("delegator", 4)
        self.keys[self.successor] = args.keys / "delegator-4"
        successor, = re.findall(r"\baleo1[a-z0-9]{110}\b", self.cli("derive-public-address", self.successor))
        self.addresses[self.successor] = self.report["accounts"]["delegator-4"] = successor

    def switch(self, cmd, *args, peer=0, failure=None):
        command = [self.args.snarkos, "developer", "proof-switch", cmd, "--network", "1", "--noupdater"]
        if cmd != "sign":
            command += ["--endpoint", ENDPOINTS[peer]]
        result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=240)
        if failure:
            require(result.returncode != 0 and failure in result.stderr + result.stdout, f"Expected {failure}")
            return
        require(result.returncode == 0, f"{cmd} failed: {result.stderr}")
        return result.stdout.strip().splitlines()[-1]

    def vote(self, action, nonce):
        literal = self.switch("payload", "--action", action)
        path = self.work / f"{action}-votes.txt"
        options = ["--payload", literal, "--signatures", path]
        payer = ["--scheme", scheme("validator", 0), "--private-key-file", self.keys["validator", 0]]
        voters = [("validator" if i in self.active else "legacy", i) for i in NODES]

        def sign(key):
            line = self.switch("sign", "--payload", literal, "--scheme", scheme(*key),
                               "--private-key-file", self.keys[key])
            require(line.split()[0] == self.addresses[key], "Unexpected vote signer")
            return line

        rows = [sign(key) for key in voters]
        path.write_text("\n".join([rows[0], rows[0], sign(self.owner)]))
        small = json.loads(self.switch("tally", *options))
        require(not small["quorum"] and small["signers"] == 1 and len(small["problems"]) == 2, "Bad partial tally")
        self.switch("submit", *options, *payer, "--dry-run", failure="Insufficient signed stake")
        path.write_text("\n".join(rows) + "\n")
        tally = json.loads(self.switch("tally", *options))
        require(tally["quorum"] and tally["signers"] == 4 and not tally["problems"], "Missing mixed quorum")
        txid = self.switch("submit", *options, *payer, "--broadcast", "--wait")
        receipt = wait_for(action, lambda: confirmed(APIS[0], txid), 180)
        tx = receipt["transaction"]["transaction"]
        h = receipt["block_height"]
        body = tx["builtin"]["body"]
        require(receipt["transaction"]["status"] == "accepted" and tx["id"] == txid
                and body["function"] == "protocol_vote", f"Vote failed at {h}")
        require({entry["address"] for entry in body["signatures"]} == {self.addresses[k] for k in voters},
                "On-chain voters differ from the signed quorum")
        self.receipts[tx["id"]] = receipt
        self.wait_height(h + 1, self.live_peers)
        disabled = action == "disable"
        rows = []
        for i in self.live_peers:
            row, = json.loads(self.switch("status", peer=i))
            require(row["system"] == "varuna" and row["nonce"] == nonce and row["disabled"] == disabled,
                    f"Unexpected switch state at peer {i}: {row}")
            require((row["start"], row["end"]) == ((h + 1, 2**32 - 1) if disabled else (0, 0)), "Wrong window")
            rows.append(row)
        self.switch("tally", *options, failure="Stale vote nonce")
        self.report.setdefault("votes", {})[action] = {
            "literal": literal, "id": tx["id"], "height": h, "fee": tx["builtin"]["body"]["base_fee"],
            "tally": tally, "partial": small, "peers": rows, "schemes": [scheme(*key) for key in voters],
        }
        print(action, h, flush=True)
        self.checkpoint(h + 1, self.live_peers)

    def mapping(self, name, address):
        return request(f"{APIS[0]}/program/credits.aleo/mapping/{name}/{address}?metadata=true")["data"]

    def transfer(self, label, sender, recipient, amount):
        return self.call(label, "transfer-public", sender,
                         ["--recipient", self.addresses[recipient], "--amount", str(amount)])

    def leave_delegation(self):
        old = self.addresses["legacy", 0]
        stake = self.mapping("bonded", self.delegator)
        require(old in stake and field(stake, "microcredits", "u64") >= 10_000 * CREDIT, "Lost legacy delegation")
        h = self.call("unbond_delegator", "stake-public", self.owner,
                      ["unbond-public", "--staker", self.delegator, "--amount", str(10_000 * CREDIT)])
        pending = self.mapping("unbonding", self.delegator)
        require(self.mapping("bonded", self.delegator) is None, "Delegation remained bonded")
        self.report["delegation"] = {"retirement_height": h, "maturity": field(pending, "height", "u32"),
                                     "unbonded_microcredits": field(pending, "microcredits", "u64")}
        self.rejected_claim("early_claim")
        require(self.mapping("unbonding", self.delegator) == pending, "Early claim changed pending funds")

    def rejected_claim(self, label):
        payer = self.addresses["validator", 0]
        before = balances(APIS[0], [payer, self.delegator], 30)[1]
        self.call(label, "stake-public", ("validator", 0), ["claim-unbond-public", "--staker", self.delegator],
                  expected="rejected")
        before[payer] -= self.report["calls"][label]["fee"]
        require(balances(APIS[0], [payer, self.delegator], 30)[1] == before, "Wrong rejection debit")

    def claim(self, i, position):
        owner = ("legacy", i)
        address = self.addresses[owner]
        amount = position["unbonded_microcredits"]
        require(position["maturity"] == position["retirement_height"] + DELAY, "Wrong unlock height")
        self.wait_height(position["maturity"], self.live_peers)
        before = balances(APIS[0], [address], 30)[1][address]
        h = self.call(f"claim_{i}", "stake-public", ("validator", 0),
                      ["claim-unbond-public", "--staker", address])
        require(h >= position["maturity"] and self.mapping("unbonding", address) is None, "Claim failed")
        require(balances(APIS[0], [address], 30)[1][address] == before + amount, "Wrong withdrawal credit")
        if i == 4:
            self.rejected_claim("duplicate_claim")
            target = self.successor
            opts = ["bond-public", "--validator", self.addresses["validator", 0],
                    "--withdrawal", self.addresses[target]]
        else:
            target = ("validator", i)
            opts = ["bond-validator", "--withdrawal", self.addresses["withdrawal", i], "--commission", "0"]
        self.transfer(f"move_{i}", owner, target, amount + (CREDIT if i == 4 else 0))
        self.call(f"rebond_{i}", "stake-public", target, [*opts, "--amount", str(amount)])

    def stake_snapshot(self):
        def sample(api):
            height = request(api + "/block/height/latest")
            roster = request(f"{api}/committee/{height}")
            require(set(roster["members"]) == {self.current_identity(i) for i in NODES}, "Wrong final committee")
            result = []
            for i in NODES:
                validator = self.current_identity(i)
                delegator = self.addresses["delegator", i]
                rows = []
                stakers = [validator, delegator]
                if i == 0:
                    stakers.append(self.addresses[self.successor])
                queries = [("bonded", staker) for staker in stakers] + [("delegated", validator)]
                for mapping, address in queries:
                    row = request(f"{api}/program/credits.aleo/mapping/{mapping}/{address}?metadata=true")
                    if row["height"] != height:
                        return None
                    rows.append(row["data"])
                require(all(validator in r for r in rows[:-1]), "Wrong validator assignment")
                amounts = [field(r, "microcredits", "u64") for r in rows[:-1]]
                weight, _, commission = roster["members"][validator]
                require(commission == 0 and sum(amounts) == integer(rows[-1], "u64") == weight, "Wrong stake weight")
                result.append(amounts)
            require(sum(map(sum, result)) == roster["total_stake"], "Wrong committee stake")
            return {"height": height, "positions": result, "committee": roster}

        def common():
            with ThreadPoolExecutor(max_workers=len(APIS)) as pool:
                states = list(pool.map(sample, APIS))
            if None in states or len({s["height"] for s in states}) > 1:
                return None
            require(all(s == states[0] for s in states), "Peers disagree on stake")
            return states[0]

        return wait_for("same-height staking snapshot", common, 180)

    def check_rewards(self):
        start = self.stake_snapshot()
        self.wait_height(start["height"] + 6, self.live_peers)
        end = self.stake_snapshot()
        positions = [row.copy() for row in start["positions"]]
        for h in range(start["height"] + 1, end["height"] + 1):
            block = request(f"{APIS[0]}/block/{h}")
            require(not block["transactions"], "Unexpected transaction in reward interval")
            reward, = [r["amount"] for r in block["ratifications"] if r["type"] == "block_reward"]
            total = sum(map(sum, positions))
            for row in positions:
                if sum(row) <= total // 4:
                    for j, amount in enumerate(row):
                        row[j] += amount * reward // total
        require(end["positions"] == positions and start["positions"] != positions, "Wrong post-migration rewards")
        for i, (self_bond, delegation, *extra) in enumerate(end["positions"]):
            require(self_bond >= self.report["rotations"][i]["unbonded_microcredits"] + 100 * CREDIT,
                    "Claimed validator funds missing from bond")
            require(delegation >= 150_000_000 * CREDIT, "Original delegation decreased")
            if i == 0:
                require(extra[0] >= self.report["delegation"]["unbonded_microcredits"], "Delegation was not restored")
        self.report["rewards"] = {"start": start, "end": end}
        self.checkpoint(end["height"], self.live_peers)

    def run(self):
        try:
            for i in self.live_peers:
                self.start(i, "genesis")
            for i in self.live_peers:
                self.ready(i)
            self.fund(28)
            for h in (27, 28, 29):
                self.checkpoint(h, self.live_peers)
            self.transfer("fund_legacy_delegator", ("legacy", 1), self.owner, 10_100 * CREDIT)
            self.call("legacy_delegation", "stake-public", self.owner,
                      ["bond-public", "--validator", self.addresses["legacy", 0], "--withdrawal", self.delegator,
                       "--amount", str(10_000 * CREDIT)])
            for i in NODES:
                self.rotate(i)
                if i == 0:
                    self.leave_delegation()
                if i == 1:
                    self.vote("disable", 1)
                    self.transfer("while_disabled", ("validator", 1), self.owner, CREDIT)
                    self.vote("enable", 2)
            self.verify_receipts(self.live_peers)
            self.claim(0, self.report["rotations"][0])
            self.claim(4, self.report["delegation"])
            for i in (1, 2, 3):
                self.claim(i, self.report["rotations"][i])
            self.check_rewards()
            self.verify_receipts(self.live_peers)
        finally:
            self.stop(list(self.nodes))
        self.report["status"] = "pass"
        self.save()
        print("V25 migration and mixed votes passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snarkos", type=Path, required=True)
    parser.add_argument("--certificate-verifier", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--genesis-keys", type=Path, required=True, help="Dev keys legacy-0 through legacy-3")
    parser.add_argument("--genesis", required=True, help="Expected network-1 genesis hash")
    args = parser.parse_args()
    args.phase = "v25"
    args.snarkos = args.snarkos.resolve()
    args.certificate_verifier = args.certificate_verifier.resolve()
    args.keys = args.work_dir.resolve() / "keys"
    os.umask(0o077)
    create_keys(args)
    Migration(args).run()
