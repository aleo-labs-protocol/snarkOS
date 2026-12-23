#!/usr/bin/env python3
"""Exercise the M2 staking lifecycle on four local network-1 validators."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from test_t_transfers import credits_call, confirmed, mapping_key, request, verify_checkpoints, wait_for


CREDIT = 1_000_000
DELEGATION = 150_000_000 * CREDIT
SELF_BOND = 100 * CREDIT
ACTIVATION = 28
DELAY = 360
SCHEMES = {"legacy": "legacy", "validator": "ml-dsa-65", "delegator": "p521", "withdrawal": "p521"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, suffix):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]+" + suffix, value), f"Expected {suffix}, got {value}")
    return int(value[:-len(suffix)])


def field(value, name, suffix):
    match = re.search(r"\b" + name + r":\s*(\d+" + suffix + r")\b", value)
    require(match, f"Missing {name} in {value}")
    return integer(match[1], suffix)


def compact(value):
    return "".join(value.split())


def snapshot(apis, addresses, timeout):
    """Bracket current-state reads on every validator and keep a single common committed height."""
    queries = [(name, "account") for name in addresses]
    queries += [(name, mapping) for name in ("delegator", "validator")
                for mapping in ("bonded", "unbonding", "withdraw")]
    queries += [("validator", "delegated"), ("validator", "committee")]

    paths = [(name, mapping, *mapping_key(addresses[name])) for name, mapping in queries]
    paths += [("validators", "metadata", "credits.aleo", "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc"),
              ("delegators", "metadata", "credits.aleo", "aleo1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqanmpl0")]

    def sample(api):
        h = request(api + "/block/height/latest")
        state = {"height": h, "roster": request(f"{api}/committee/{h}")}
        for name, mapping, program, key in paths:
            row = request(f"{api}/program/{program}/mapping/{mapping}/{quote(key, safe='')}?metadata=true")
            if row["height"] != h:
                return None
            state.setdefault(mapping, {})[name] = row["data"]
        return state if request(api + "/block/height/latest") == h else None

    def common():
        with ThreadPoolExecutor(max_workers=len(apis)) as pool:
            samples = list(pool.map(sample, apis))
        if any(s is None for s in samples) or len({s["height"] for s in samples}) != 1:
            return None
        require(all(s == samples[0] for s in samples), f"Peer mapping disagreement at {samples[0]['height']}")
        return samples[0]
    return wait_for("all four validators to report identical mappings at a common tip", common, timeout)


def committed_blocks(api, start, end):
    for lo in range(start, end + 1, 10):
        hi = min(lo + 10, end + 1)
        blocks = request(f"{api}/blocks?start={lo}&end={hi}")
        require([b["header"]["metadata"]["height"] for b in blocks] == list(range(lo, hi)), "Incomplete block range")
        yield from blocks


def check_rewards(api, start, end, registration, exit_height, unbonded, calls):
    """Apply the zero-commission fixture's reward recurrence to every committed block in the interval."""
    legacy = {addr: stake for addr, (stake, _, _) in start["committee"]["members"].items()}
    require(len(legacy) == 4, "Expected four legacy validators")
    v = d = 0
    credited = {name: 0 for name in ["legacy", "validator", "delegator"]}
    ratified = 0
    expected_ids = {r["id"] for r in calls if start["height"] < r["height"] <= end["height"]}
    seen_ids = []
    for block in committed_blocks(api, start["height"] + 1, end["height"]):
        h = block["header"]["metadata"]["height"]
        require("solutions" not in block["solutions"], f"Unexpected puzzle payouts at height {h}")
        seen_ids.extend(tx["transaction"]["id"] for tx in block["transactions"])
        reward, = [r["amount"] for r in block["ratifications"] if r["type"] == "block_reward"]
        ratified += reward
        if h == registration:
            v, d = SELF_BOND, DELEGATION
        active = registration <= h < exit_height
        total = sum(legacy.values()) + (v + d if active else 0)
        for address, stake in legacy.copy().items():
            amount = reward * stake // total if stake <= total // 4 else 0
            legacy[address] += amount
            credited["legacy"] += amount
        if active and v + d <= total // 4:
            vr, dr = reward * v // total, reward * d // total
            credited["validator"] += vr
            credited["delegator"] += dr
            v, d = v + vr, d + dr
    require(set(seen_ids) == expected_ids and len(seen_ids) == len(expected_ids), "Unexpected transaction flow")
    for addr, stake in legacy.items():
        require(end["committee"]["members"][addr][0] == stake, f"Legacy reward mismatch for {addr}")
    require(all(credited.values()), "Both transparent stakers and the legacy validators must earn rewards")
    for name, amount in [("validator", v), ("delegator", d)]:
        require(field(unbonded["unbonding"][name], "microcredits", "u64") == amount, f"{name} unbond/reward mismatch")
    return {"first_height": start["height"] + 1, "last_height": end["height"], "ratified": ratified,
            "credited": credited, "rounding_or_ineligible": ratified - sum(credited.values())}


class Rehearsal:
    def __init__(self, args):
        self.args = args
        self.apis = [e.rstrip("/") + "/v2/testnet" for e in args.endpoint]
        self.api = self.apis[0]
        self.data = json.loads(args.evidence.read_text()) if args.phase != "bond" else {
            "network": 1, "activation_height": ACTIVATION, "validators": 4, "calls": {}, "samples": {},
        }
        self.addresses = {}
        for name in SCHEMES:
            output = self.cli(name, "derive-public-address")
            found = re.findall(r"\baleo(?:t)?1[023456789acdefghjklmnpqrstuvwxyz]+\b", output)
            require(len(found) == 1, f"Failed to derive {name}")
            self.addresses[name] = found[0]
        require(len(set(self.addresses.values())) == 4, "The fixture requires four distinct accounts")
        require(self.data.setdefault("addresses", self.addresses) == self.addresses, "Fixture keys changed")
        genesis = request(self.api + "/block/0")["block_hash"]
        require(self.data.setdefault("genesis_hash", genesis) == genesis, "Genesis changed")

    def cli(self, name, command, *args):
        return subprocess.check_output([
            self.args.snarkos, "developer", command, "--noupdater", "--network", "1", "--scheme", SCHEMES[name],
            "--private-key-file", str(getattr(self.args, name + "_key")), *args,
        ], text=True, timeout=self.args.timeout)

    def save(self):
        temp = self.args.evidence.with_suffix(".tmp")
        temp.write_text(json.dumps(self.data, indent=2) + "\n")
        temp.replace(self.args.evidence)

    def wait_height(self, height):
        wait_for(f"height {height}", lambda: True if request(self.api + "/block/height/latest") >= height else None,
                 self.args.height_timeout)

    def sample(self, label):
        state = snapshot(self.apis, self.addresses, self.args.timeout)
        # The mapping and the historical committee are separate REST surfaces.
        state["validator_state"] = state.pop("committee")["validator"]
        state["committee"] = state.pop("roster")
        expected = self.data.get("liquid")
        actual = {n: integer(v, "u64") if v is not None else 0 for n, v in state["account"].items()}
        if expected is None:
            self.data["liquid"] = actual
        else:
            require(actual == expected, f"Liquid balances at {label}: expected {expected}, got {actual}")
        validators = 4 + int(state["validator_state"] is not None)
        delegators = int(state["bonded"]["delegator"] is not None)
        counts = {name: 0 if v is None else integer(v, "u32") for name, v in state["metadata"].items()}
        require(counts == {"validators": validators, "delegators": delegators}, f"Wrong staking counts at {label}")
        self.data["samples"][label] = state
        self.save()
        print(f"{label} at height {state['height']}", flush=True)
        return state

    def submit(self, label, payer, function, expected="accepted", *, priority_fee=0, **fields):
        require(label not in self.data["calls"], f"Already submitted {label}")
        transfer = function == "transfer_public"
        args = [] if transfer else [function.replace("_", "-")]
        for key, value in fields.items():
            args.extend(["--" + key.replace("_", "-"), str(value).lower() if isinstance(value, bool) else str(value)])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signed.json"
            common = ["--endpoint", self.args.endpoint[0], "--priority-fee", str(priority_fee),
                      "--store", str(path), "--store-format", "string"]
            self.cli(payer, "transfer-public" if transfer else "stake-public", *common, *args)
            signed = json.loads(path.read_text())
        body = credits_call(signed)
        require(body["function"] == function and body["signer"] == self.addresses[payer]
                and body["priority_fee"] == priority_fee
                and all(body[k] == v for k, v in fields.items()), f"CLI intent differs for {label}")
        tx_id = signed["id"]
        require(request(self.api + "/transaction/broadcast?check_transaction=true", signed) == tx_id,
                f"Wrong broadcast ID for {label}")
        receipt = wait_for(tx_id, lambda: confirmed(self.api, tx_id), self.args.timeout)
        tx = receipt["transaction"]
        require(tx["status"] == expected and tx["type"] == "proofless_execution" and tx["transaction"] == signed,
                f"Unexpected receipt for {label} at height {receipt['block_height']}: {tx['status']}")
        if expected == "rejected":
            require([op["type"] for op in tx["finalize"]] == ["update_key_value"], f"Expected fee only for {label}")
        fee = body["base_fee"] + body["priority_fee"]
        self.data["liquid"][payer] -= fee
        if expected == "accepted" and function in ("transfer_public", "bond_validator", "bond_public"):
            self.data["liquid"][payer] -= fields["amount"]
            if transfer:
                recipient, = [n for n, addr in self.addresses.items() if addr == fields["recipient"]]
                self.data["liquid"][recipient] += fields["amount"]
        self.data["calls"][label] = {"id": tx_id, "height": receipt["block_height"], "block_hash": receipt["block_hash"],
                                     "status": expected, "fee": fee, "function": function, "fields": fields,
                                     "signer": self.addresses[payer], "operations": len(tx["finalize"])}
        self.save()
        return receipt["block_height"]

    def bond(self):
        a = self.addresses
        self.wait_height(ACTIVATION)
        opening = self.sample("opening")
        require(not any(opening["bonded"].values()) and not any(opening["unbonding"].values()), "Fixture has stake")
        require(not any(opening["account"][n] for n in ("validator", "delegator", "withdrawal")),
                "Use fresh transparent accounts")
        for who, amount in [("validator", SELF_BOND + 100 * CREDIT), ("delegator", DELEGATION + 100 * CREDIT),
                            ("withdrawal", 10_100 * CREDIT)]:
            self.submit("fund_" + who, "legacy", "transfer_public", recipient=a[who], amount=amount)
        self.submit("prebond", "delegator", "bond_public", validator=a["validator"], withdrawal=a["delegator"],
                    amount=DELEGATION)
        pre = self.sample("prebond")
        require(len(pre["committee"]["members"]) == 4
                and pre["validator_state"] is None and pre["bonded"]["validator"] is None
                and field(pre["bonded"]["delegator"], "microcredits", "u64") == DELEGATION
                and integer(pre["delegated"]["validator"], "u64") == DELEGATION, "Invalid predelegation state")
        registration = self.submit("register", "validator", "bond_validator", withdrawal=a["withdrawal"],
                                   amount=SELF_BOND, commission=0)
        # The priority fee raises this block's reward above the rounding threshold for the 100-credit self-bond.
        self.submit("close", "validator", "set_validator_state", is_open=False, priority_fee=20 * CREDIT)
        self.submit("closed_delegation", "withdrawal", "bond_public", "rejected", validator=a["validator"],
                    withdrawal=a["withdrawal"], amount=10_000 * CREDIT)
        self.submit("unauthorized_exit", "validator", "unbond_public", "rejected", staker=a["validator"], amount=1)
        mixed = self.sample("mixed")
        roster = mixed["committee"]
        validator = a["validator"]
        require(set(roster["members"]) == set(pre["committee"]["members"]) | {validator}, "Mixed roster mismatch")
        stake, is_open, commission = roster["members"][validator]
        require(stake == sum(field(v, "microcredits", "u64") for v in mixed["bonded"].values())
                == integer(mixed["delegated"]["validator"], "u64") and not is_open and commission == 0,
                "Mixed stake or validator settings mismatch")
        require(roster["total_stake"] - stake >= 2 * roster["total_stake"] // 3 + 1, "Legacy quorum unavailable")
        for staker, payee in [("validator", "withdrawal"), ("delegator", "delegator")]:
            require(compact(mixed["withdraw"][staker]) == compact(mapping_key(a[payee])[1]), "Wrong payout address")
        self.check_mixed_certificate(registration)
        # The validator's withdrawal key can force the whole delegation out with a zero amount.
        exit_height = self.submit("force_exit", "withdrawal", "unbond_public", staker=a["delegator"], amount=0)
        self.submit("early_claim", "delegator", "claim_unbond_public", "rejected", staker=a["validator"])
        exited = self.sample("unbonded")
        require(not any(exited["bonded"].values()) and exited["validator_state"] is None
                and a["validator"] not in exited["committee"]["members"] and len(exited["committee"]["members"]) == 4,
                "Expected removal of both transparent positions and the validator")
        pending = exited["unbonding"]
        maturity = exit_height + DELAY
        require(all(field(v, "height", "u32") == maturity for v in pending.values())
                and self.data["calls"]["early_claim"]["height"] < maturity, "Incorrect maturity or early claim")
        self.data["maturity"] = maturity
        self.data["rewards_microcredits"] = check_rewards(
            self.api, pre, exited, registration, exit_height, exited, self.data["calls"].values()
        )
        self.verify()
        self.save()

    def check_mixed_certificate(self, registration):
        self.wait_height(registration + 55)
        height = request(self.api + "/block/height/latest")
        block = request(f"{self.api}/block/{height}")
        rounds = block["authority"]["subdag"]["subdag"]
        anchor_round = max(map(int, rounds))
        leader, = rounds[str(anchor_round)]
        header = leader["batch_header"]
        require(header["round"] == anchor_round, "Unexpected leader certificate round")
        lookback = max(0, anchor_round - (1 if anchor_round % 2 == 0 else 2) - 100)
        lo, hi = registration, height
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if request(f"{self.api}/committee/{mid}")["starting_round"] <= lookback:
                lo = mid
            else:
                hi = mid - 1
        roster = request(f"{self.api}/committee/{lo}")
        require(roster["starting_round"] <= lookback and header["committee_id"] == roster["id"]
                and self.addresses["validator"] in roster["members"],
                "Leader certificate must use the historical mixed committee")
        legacy = {address: stake for address, (stake, _, _) in roster["members"].items()
                  if address != self.addresses["validator"]}
        quorum = 2 * roster["total_stake"] // 3 + 1
        require(len(legacy) == 4 and header["author"] in legacy and len(leader["signatures"]) == 3
                and sum(legacy.values()) >= quorum > sum(legacy.values()) - min(legacy.values()),
                "Expected a certificate requiring all four legacy validators")
        self.data["mixed_certificate"] = {"height": height, "round": anchor_round, "lookback_round": lookback,
                                          "roster_height": lo, "committee_id": roster["id"],
                                          "batch_id": header["batch_id"], "author": header["author"],
                                          "endorsements": len(leader["signatures"]), "quorum": quorum,
                                          "legacy_stake": legacy}
        self.save()

    def claim(self):
        self.verify()
        unbonded = self.data["samples"]["unbonded"]
        self.wait_height(unbonded["height"] + 1)
        restored = self.sample("before_claim")
        require(all(restored[key] == unbonded[key] for key in ("bonded", "unbonding", "withdraw")),
                "Pending withdrawals changed before claim")
        self.wait_height(self.data["maturity"])
        pending = self.data["samples"]["unbonded"]["unbonding"]
        for staker, payer, dest in [("validator", "delegator", "withdrawal"), ("delegator", "validator", "delegator")]:
            h = self.submit("claim_" + staker, payer, "claim_unbond_public", staker=self.addresses[staker])
            require(h >= self.data["maturity"], "Claim preceded maturity")
            self.data["liquid"][dest] += field(pending[staker], "microcredits", "u64")
        self.submit("repeat_claim", "delegator", "claim_unbond_public", "rejected", staker=self.addresses["validator"])
        state = self.sample("claimed")
        require(all(not any(state[m].values()) for m in ("withdraw", "unbonding", "bonded")), "Stake entries remain")
        opening = self.data["samples"]["opening"]
        calls = self.data["calls"]
        allocation = check_rewards(self.api, opening, state, calls["register"]["height"], calls["force_exit"]["height"],
                                   unbonded, calls.values())
        def holdings(sample):
            public = sum(integer(v, "u64") for v in sample["account"].values() if v is not None)
            return public + sample["committee"]["total_stake"]
        change = holdings(state) - holdings(opening)
        fees = sum(call["fee"] for call in calls.values())
        credited = sum(allocation["credited"].values())
        require(change == credited - fees, f"Unreconciled microcredits: {change - credited + fees}")
        self.data["conservation_microcredits"] = {**allocation, "fees": fees, "holding_change": change,
                                                  "unreconciled": change - credited + fees}
        self.verify()
        self.save()

    def verify(self):
        calls = self.data["calls"].values()
        receipts = {}
        for row in calls:
            receipt = confirmed(self.api, row["id"])
            require(receipt and receipt["block_height"] == row["height"] and receipt["block_hash"] == row["block_hash"],
                    "Stored receipt metadata mismatch")
            tx = receipt["transaction"]
            require(tx["status"] == row["status"] and tx["transaction"]["id"] == row["id"], "Stored receipt mismatch")
            receipts[row["id"]] = receipt
        heights = {ACTIVATION - 1, ACTIVATION, *(r["height"] for r in calls)}
        if cert := self.data.get("mixed_certificate"):
            heights.update((cert["height"], cert["roster_height"]))
        for sample in self.data["samples"].values():
            h = sample["height"]
            heights.add(h)
            for api in self.apis:
                require(request(f"{api}/committee/{h}") == sample["committee"], f"Historical roster mismatch at {h}")
        checkpoints = verify_checkpoints(self.apis, heights, self.args.timeout, receipts)
        previous = self.data.setdefault("checkpoints", {})
        for h, block in checkpoints.items():
            require(previous.setdefault(str(h), block) == block, f"Historical checkpoint mismatch at {h}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=["bond", "claim", "verify"])
    p.add_argument("--endpoint", action="append", required=True, help="REST base URL, once per validator")
    for role in SCHEMES:
        p.add_argument("--" + role + "-key", type=Path, required=True)
    p.add_argument("--snarkos", default="snarkos")
    p.add_argument("--timeout", type=int, default=180)
    p.add_argument("--height-timeout", type=int, default=3600)
    p.add_argument("--evidence", required=True, type=Path)
    args = p.parse_args()
    require(len(set(args.endpoint)) == len(args.endpoint) == 4, "Supply four distinct validator endpoints")
    require(args.phase != "bond" or not args.evidence.exists(), "Use a new evidence path for a fresh rehearsal")
    run = Rehearsal(args)
    getattr(run, args.phase)()


if __name__ == "__main__":
    main()
