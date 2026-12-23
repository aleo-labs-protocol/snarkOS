#!/usr/bin/env python3
"""Exercise consensus signing on four retained network-1 dev validators.

Run fund once. After it stops the nodes, copy the funded directory for each later phase.
The signers phase rotates two operators and records certificates from the three-scheme
committee. The handoff phase rotates all four, restarts them and replays the stopped ledgers.
The replay phase repeats the checked read of those ledgers using the saved public evidence.
The key directory supplies a distinct key file for every role and operator.
"""

import argparse
import hashlib
import json
import re
import signal
import subprocess
import tempfile
import time
from functools import lru_cache
from pathlib import Path
from urllib.error import URLError

from test_t_staking import field, require
from test_t_transfers import confirmed, request, verify_checkpoints, wait_for


CREDIT = 1_000_000
SCHEMES = ("p521", "ml-dsa-65", "p521", "ml-dsa-65")
ROLES = ("legacy", "validator", "delegator", "withdrawal")
NODES = range(4)
ENDPOINTS = [f"http://127.0.0.1:{3030 + i}" for i in range(6)]
APIS = [url + "/v2/testnet" for url in ENDPOINTS]


def scheme(role, index):
    if role == "legacy":
        return "legacy"
    if role == "withdrawal":
        return "p521"
    return SCHEMES[index if role == "validator" else (index + 1) % len(SCHEMES)]


class Handoff:
    def __init__(self, args):
        self.args = args
        self.work = args.work_dir.resolve()
        self.nodes = {}
        self.log_paths = {}
        self.accounting = None
        self.receipts = {}
        self.keys = {(role, i): args.keys / f"{role}-{i}" for i in NODES for role in ROLES}
        self.addresses = {}
        for key in self.keys:
            out = self.cli("derive-public-address", key)
            address, = re.findall(r"\baleo(?:t)?1[023456789acdefghjklmnpqrstuvwxyz]+\b", out)
            self.addresses[key] = address
        if len(set(self.addresses.values())) != len(self.keys):
            raise ValueError("Every role needs a distinct key")
        self.report = {"genesis_hash": args.genesis, "calls": {}, "rotations": [], "checkpoints": {},
                       "accounts": {f"{role}-{i}": address for (role, i), address in self.addresses.items()}}
        self.active = set()
        self.live_peers = list(range(5)) if args.phase == "handoff" else list(NODES)

    def cli(self, action, key, *opts):
        role, i = key
        cmd = [self.args.snarkos, "developer", action, "--noupdater", "--network", "1",
               "--private-key-file", self.keys[key]]
        if action != "execute":
            cmd += ["--scheme", scheme(role, i)]
        return subprocess.check_output([*cmd, *opts], text=True, timeout=900 if action == "execute" else 360)

    def save(self):
        path = self.work / (self.args.phase + "-evidence.json")
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(self.report, indent=2) + "\n")
        temp.replace(path)

    def start(self, i, phase):
        require(i not in self.nodes, f"Node {i} is already running")
        cmd = [self.args.snarkos, "start", "--noupdater", "--nobanner", "--nocdn", "--nodisplay", "--no-dev-txs",
               "--dev", str(i), "--network", "1", "--dev-num-validators", "4", "--dev-num-clients", "2",
               "--rest", f"127.0.0.1:{3030+i}", "--node", f"127.0.0.1:{4130+i}", "--rest-rps", "400",
               "--ledger-storage", self.work / f"ledger-{i}", "--node-data-storage", self.work / f"node-{i}",
               "--logfile", self.work / f"{phase}-node-{i}.log", "--verbosity", "1"]
        if i in NODES:
            cmd += ["--validator", "--bft", f"127.0.0.1:{5000+i}"]
            if i in self.active:
                cmd += ["--dev-validator-scheme", SCHEMES[i], "--dev-validator-key-file", self.keys["validator", i]]
        else:
            cmd += ["--client"]
        self.log_paths[i] = self.work / f"{phase}-node-{i}.log"
        with (self.work / f"{phase}-console-{i}.log").open("x") as log:
            self.nodes[i] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=self.work)

    def ready(self, i):
        def probe():
            require(self.nodes[i].poll() is None, f"Node {i} exited before REST readiness")
            try:
                block = request(APIS[i] + "/block/0")
            except (OSError, URLError):
                return None
            require(block["block_hash"] == self.args.genesis, f"Wrong genesis on node {i}")
            return True
        wait_for(f"REST on node {i}", probe, 240)

    def stop(self, ids):
        processes = {i: self.nodes.pop(i) for i in ids if i in self.nodes}
        for process in processes.values():
            if process.poll() is None:
                process.terminate()
        statuses = {}
        for i, process in processes.items():
            try:
                statuses[i] = process.wait(timeout=35)
            except subprocess.TimeoutExpired:
                process.kill()
                statuses[i] = process.wait()
        if statuses:
            self.report.setdefault("stops", []).append(statuses)
            self.save()
        require(all(code in (0, -signal.SIGTERM) for code in statuses.values()), f"Unclean node exit: {statuses}")

    def height(self, i=0):
        return request(APIS[i] + "/block/height/latest")

    def wait_height(self, height, nodes):
        nodes = tuple(nodes)
        current = min(self.height(i) for i in nodes)
        last_progress = time.monotonic()

        def at_target():
            nonlocal current, last_progress
            observed = min(self.height(i) for i in nodes)
            if observed > current:
                current, last_progress = observed, time.monotonic()
            require(time.monotonic() - last_progress < 300, f"Common height stalled at {current} before {height}")
            return current >= height or None

        # Claim maturity is 360 blocks, and a fresh client syncs from genesis.
        wait_for(f"nodes {nodes} to reach block {height}", at_target, max(300, 15 * (height - current)))

    def checkpoint(self, height, nodes):
        checks = verify_checkpoints([APIS[i] for i in nodes], [height], 180)
        self.report["checkpoints"][str(height)] = checks[height]
        self.save()
        return checks[height]

    def call(self, label, command, key, opts, expected="accepted"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "call.json"
            self.cli(command, key, "--endpoint", ENDPOINTS[0], "--store", str(path), "--store-format", "string", *opts)
            tx = json.loads(path.read_text())
        txid = tx["id"]
        require(request(APIS[0] + "/transaction/broadcast?check_transaction=true", tx) == txid, "Broadcast ID mismatch")
        receipt = wait_for(label, lambda: confirmed(APIS[0], txid), 240)
        require(receipt["transaction"]["status"] == expected and receipt["transaction"]["transaction"] == tx,
                f"{label} failed at height {receipt['block_height']}")
        if expected == "rejected":
            require([op["type"] for op in receipt["transaction"]["finalize"]] == ["update_key_value"],
                    f"{label} must charge only the fee")
        self.report["calls"][label] = {"id": txid, "height": receipt["block_height"], "hash": receipt["block_hash"],
                                       "status": expected, "fee": tx.get("proofless_execution", {}).get("body", {}).get("base_fee")}
        self.receipts[txid] = receipt
        print(label, receipt["block_height"], flush=True)
        self.save()
        return receipt["block_height"]

    def fund(self, activation=120):
        self.wait_height(activation, NODES)
        initial = request(APIS[0] + "/committee/latest")
        require(set(initial["members"]) == {self.addresses["legacy", i] for i in NODES},
                "Funding expects the four default genesis validators")
        for i in NODES:
            # Dev genesis spends part of validator 0's public balance. The other three split its shortfall equally.
            funding = [("delegator", i, 75_000_100 if i == 0 else 150_000_100), ("validator", i, 1_000)]
            if i:
                funding.append(("delegator", 0, 25_000_000))
            for role, recipient, amount in funding:
                self.call(f"fund_{i}_{role}_{recipient}", "transfer-public", ("legacy", i),
                          ["--recipient", self.addresses[role, recipient], "--amount", str(amount*CREDIT)])
        self.verify_receipts(NODES)

    def verify_receipts(self, nodes):
        heights = {r["block_height"] for r in self.receipts.values()}
        rows = verify_checkpoints([APIS[i] for i in nodes], heights, 240, self.receipts)
        self.report["checkpoints"].update({str(k): v for k, v in rows.items()})
        self.save()

    @lru_cache(maxsize=2048)
    def committee_at(self, height):
        return request(f"{APIS[0]}/committee/{height}")

    def historical_committee(self, height, round_):
        cutoff = max(0, round_ - (1 if round_ % 2 == 0 else 2) - 100)
        lo, hi = 0, height
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.committee_at(mid)["starting_round"] <= cutoff:
                lo = mid
            else:
                hi = mid - 1
        roster = self.committee_at(lo)
        require(roster["starting_round"] <= cutoff, "Committee starts after its lookback round")
        return cutoff, lo, roster

    def lookback_ready(self, registration, successor, old):
        def check():
            tip = self.height()
            block = request(f"{APIS[0]}/block/{tip}")
            cutoff, lo, roster = self.historical_committee(tip, block["header"]["metadata"]["round"])
            if lo < registration or successor not in roster["members"]:
                return None
            active = {self.current_identity(i) for i in NODES}
            require(old in active and successor not in active, "Unexpected active signer set before handoff")
            quorum = 2 * roster["total_stake"] // 3 + 1
            reachable_stakes = {}
            for label, reachable in (("before", active), ("after", active - {old} | {successor})):
                stake = sum(roster["members"][a][0] for a in reachable)
                require(stake >= quorum, "Handoff would lose quorum")
                require(4 * (roster["total_stake"] - stake) <= roster["total_stake"], "Silent stake exceeds 25%")
                reachable_stakes[label] = stake
            return {"height": tip, "round": block["header"]["metadata"]["round"], "lookback_round": cutoff,
                    "roster_height": lo, "committee": roster["id"], "quorum": quorum,
                    "total_stake": roster["total_stake"], "reachable_stake": reachable_stakes}
        return wait_for("historically eligible signer", check, 650)

    def current_identity(self, i):
        return self.report["rotations"][i]["t_address"] if i in self.active else self.addresses["legacy", i]

    def verified_batch(self, height, block, round_, cert, anchor):
        header = cert["batch_header"]
        require(header["round"] == round_, "Certificate is in the wrong sub-DAG round")
        cutoff, roster_height, roster = self.historical_committee(height, round_)
        require(roster["id"] == header["committee_id"], "Wrong historical committee")
        data = {"genesis": self.args.genesis, "committee": roster, "certificate": cert}
        cmd = [self.args.certificate_verifier]
        if not anchor:
            cmd.append("--non-anchor")
        raw = subprocess.check_output(cmd, input=json.dumps(data), text=True, timeout=60)
        row = json.loads(raw)
        require(row["round"] == round_ and row["batch_id"] == header["batch_id"], "Different verified batch")
        row.update(height=height, block_hash=block["block_hash"])
        return row, {"height": height, "lookback_round": cutoff, "roster_height": roster_height, "input": data}

    def wait_for_new_signer(self, address, first_height, not_before=0):
        evidence = {}
        cursor = first_height

        def scan():
            nonlocal cursor
            for h in range(cursor, self.height() + 1):
                block = request(f"{APIS[0]}/block/{h}")
                rounds = block["authority"]["subdag"]["subdag"]
                anchor = max(map(int, rounds))
                cert, = rounds[str(anchor)]
                cursor = h + 1
                if cert["batch_header"]["timestamp"] < not_before:
                    continue
                row, _ = self.verified_batch(h, block, anchor, cert, True)
                if address == row["author"]:
                    evidence.setdefault("first_authored", row)
                if address in row["endorsers"]:
                    evidence.setdefault("first_endorsed", row)
                if len(evidence) == 2:
                    return evidence
            return None
        return wait_for("new validator to lead and endorse a different finalized batch", scan, 480)

    def observe_roster(self, first_height, minimum_round, count, require_all_roles):
        identities = {self.current_identity(i) for i in NODES}
        signers = {self.addresses["validator" if i in self.active else "legacy", i] for i in NODES}
        seen, leaders, endorsers = set(), {}, {}
        cursor = first_height
        certificates = []

        def scan():
            nonlocal cursor
            for h in range(cursor, self.height() + 1):
                block = request(f"{APIS[0]}/block/{h}")
                rounds = block["authority"]["subdag"]["subdag"]
                anchor = max(map(int, rounds))
                for number in sorted(map(int, rounds)):
                    if number < minimum_round:
                        continue
                    _, _, roster = self.historical_committee(h, number)
                    if set(roster["members"]) != identities:
                        continue
                    batches = rounds[str(number)]
                    require(batches and (number != anchor or len(batches) == 1), "Invalid finalized round")
                    for batch in batches:
                        row, _ = self.verified_batch(h, block, number, batch, number == anchor)
                        participants = {row["author"], *row["endorsers"]}
                        require(participants <= signers, "Inactive identity signed after historical exclusion")
                        certificates.append(row)
                        if number == anchor:
                            leaders.setdefault(row["author"], row["batch_id"])
                        for signer in row["endorsers"]:
                            endorsers.setdefault(signer, row["batch_id"])
                    seen.add(number)
                cursor = h + 1
                ordered = sorted(seen)
                for index in range(len(ordered) - count + 1):
                    start, end = ordered[index], ordered[index + count - 1]
                    if end - start == count - 1 and (not require_all_roles or leaders.keys() == endorsers.keys() == signers):
                        return {"first_round": start, "last_round": end, "through_height": h,
                                "leaders": leaders, "endorsers": endorsers, "certificates": certificates}
            return None
        result = wait_for(f"{count} consecutive rounds with the expected signers", scan, 900)
        self.checkpoint(result["through_height"], self.live_peers)
        return result

    def rotate(self, i):
        v, d, w = (self.addresses[r, i] for r in ("validator", "delegator", "withdrawal"))
        old = self.addresses["legacy", i]
        self.call(f"prebond_{i}", "stake-public", ("delegator", i),
                  ["bond-public", "--validator", v, "--withdrawal", d, "--amount", str(150_000_000*CREDIT)])
        h = self.call(f"register_{i}", "stake-public", ("validator", i),
                      ["bond-validator", "--withdrawal", w, "--amount", str(100*CREDIT), "--commission", "0"])
        roster = request(f"{APIS[0]}/committee/{h}")
        require(len(roster["members"]) == 5 and {old, v} <= set(roster["members"]), "Missing old/new overlap")
        if self.accounting is not None:
            self.accounting.checkpoint(f"registration_{i}", min_height=h)
        eligible = self.lookback_ready(h, v, old)
        step = {"operator": i, "scheme": SCHEMES[i], "t_address": v, "eligible": eligible}
        self.report["rotations"].append(step)
        self.stop([i])
        self.active.add(i)
        self.save()
        self.start(i, f"handoff-{i}")
        self.ready(i)
        step.update(self.wait_for_new_signer(v, eligible["height"] + 1))
        for height in {step["first_authored"]["height"], step["first_endorsed"]["height"]}:
            self.checkpoint(height, self.live_peers)
        if self.args.phase == "handoff" and i == 0:
            before = min(self.height(node) for node in self.live_peers)
            self.checkpoint(before, self.live_peers)
            self.stop([i])
            time.sleep(10)
            restarted = int(time.time()) + 1
            self.start(i, "overlap-restart")
            self.ready(i)
            proof = self.wait_for_new_signer(v, before + 1, restarted)
            after = max(row["height"] for row in proof.values())
            self.checkpoint(after, self.live_peers)
            step["overlap_restart"] = {"before": before, "after": after, "not_before_unix": restarted, **proof}
        stake = request(f"{APIS[0]}/program/credits.aleo/mapping/bonded/{old}")
        amount = field(stake, "microcredits", "u64")
        if self.args.phase == "v25":
            removal = self.call(f"unbond_legacy_{i}", "stake-public", ("legacy", i),
                                ["unbond-public", "--staker", old, "--amount", str(amount)])
        else:
            removal = self.call(f"unbond_legacy_{i}", "execute", ("legacy", i),
                                ["credits.aleo", "unbond_public", old, f"{amount}u64"])
        after = request(f"{APIS[0]}/committee/{removal}")
        require(set(after["members"]) == {self.current_identity(n) for n in NODES}, "Unexpected roster after legacy exit")
        step["retirement_height"] = removal
        pending = request(f"{APIS[0]}/program/credits.aleo/mapping/unbonding/{old}")
        step["maturity"] = field(pending, "height", "u32")
        step["unbonded_microcredits"] = field(pending, "microcredits", "u64")
        self.save()
        if self.accounting is not None:
            self.accounting.checkpoint(f"retirement_{i}", min_height=removal)
            step["after_exclusion"] = self.observe_roster(removal, after["starting_round"], 20, False)
            self.save()

    def check_funding(self):
        funding = json.loads((self.work/"fund-evidence.json").read_text())
        require(funding["accounts"] == self.report["accounts"] and funding["genesis_hash"] == self.args.genesis,
                "Funding belongs to different test keys or genesis")
        self.wait_height(240, NODES)

    def record_mixed_signers(self):
        first = self.height() + 1
        expected_roles = {self.addresses["validator" if i < 2 else "legacy", i] for i in NODES}
        schemes = {a: scheme(role, i) for (role, i), a in self.addresses.items()}
        leaders, voters = {}, {}
        by_author_scheme = {}
        mixed_certificate = None
        cursor = first
        proofs = {}

        def scan():
            nonlocal mixed_certificate, cursor
            for h in range(cursor, self.height() + 1):
                block = request(f"{APIS[0]}/block/{h}")
                rounds = block["authority"]["subdag"]["subdag"]
                round_ = max(map(int, rounds))
                leader, = rounds[str(round_)]
                row, proof = self.verified_batch(h, block, round_, leader, True)
                participants = set(row["endorsers"]) | {row["author"]}
                require(participants <= expected_roles, "Inactive validator signed in the mixed window")
                proofs[h] = proof
                leaders.setdefault(row["author"], row)
                for voter in row["endorsers"]:
                    voters.setdefault(voter, row)
                if {schemes.get(identity) for identity in participants} == {"legacy", "p521", "ml-dsa-65"}:
                    mixed_certificate = row
                    by_author_scheme.setdefault(schemes[row["author"]], row)
                cursor = h + 1
                if expected_roles <= leaders.keys() and expected_roles <= voters.keys() and len(by_author_scheme) == 3:
                    return h
            return None
        last = wait_for("all live signer schemes as leaders and endorsers", scan, 480)
        heights = {r["height"] for r in [*leaders.values(), *voters.values(), *by_author_scheme.values(), mixed_certificate]}
        for height in sorted(heights):
            self.checkpoint(height, self.live_peers)
        self.report["mixed_window"] = {"first": first, "last": last, "leaders": leaders, "endorsers": voters,
                                       "three_scheme_certificate": mixed_certificate, "by_author_scheme": by_author_scheme,
                                       "proofs": [proofs[h] for h in sorted(heights)]}
        self.save()

    def signers(self):
        self.check_funding()
        for i in (0, 1):
            self.rotate(i)
        self.record_mixed_signers()
        self.verify_receipts(NODES)
        self.report["through_height"] = min(self.height(i) for i in NODES)
        self.checkpoint(self.report["through_height"], NODES)

    def handoff(self):
        from test_t_handoff_accounting import HandoffAccounting
        from test_t_handoff_performance import observe_performance

        self.check_funding()
        funded = json.loads((self.work / "fund-evidence.json").read_text())
        self.report["calls"].update(funded["calls"])
        self.report["checkpoints"].update(funded["checkpoints"])
        self.accounting = HandoffAccounting(APIS[:4], self.addresses, self.report["calls"], genesis_hash=self.args.genesis)
        self.report["accounting"] = self.accounting.evidence
        self.accounting.checkpoint("opening")
        for height in (119, 120, 121, 239, 240, 241):
            self.checkpoint(height, self.live_peers)
        performance = self.report["performance"] = {}
        performance["baseline"] = observe_performance(self, "baseline")
        self.save()
        for i in NODES:
            self.rotate(i)
            if i == 1:
                self.record_mixed_signers()
                performance["mixed"] = observe_performance(self, "mixed")
                self.save()
        performance["final"] = observe_performance(self, "final")
        self.save()

        self.report["before_restart"] = max(self.height(i) for i in NODES)
        pre_block = request(f"{APIS[0]}/block/{self.height()}")
        pre_round = pre_block["header"]["metadata"]["round"]
        self.stop(NODES)
        self.save()
        time.sleep(30)
        started = time.monotonic()
        for i in NODES:
            self.start(i, "recovery")
        for i in NODES:
            self.ready(i)
        self.report["reopened_heights"] = [self.height(i) for i in NODES]
        target = max(self.report["before_restart"], *self.report["reopened_heights"]) + 1
        wait_for("all four validators and the observer to finalize after restart",
                 lambda: min(self.height(i) for i in self.live_peers) >= target or None,
                 max(0, 120 - (time.monotonic() - started)))
        self.report["restart_seconds"] = time.monotonic() - started
        require(self.report["restart_seconds"] <= 120, "Restart exceeded 120 seconds")
        self.checkpoint(target, self.live_peers)
        self.report["after_restart"] = target
        final = self.observe_roster(target, pre_round + 1, 50, True)
        self.report["recovered_signers"] = final
        final_roster = self.committee_at(final["through_height"])
        require(set(final_roster["members"]) == {self.addresses["validator", i] for i in NODES},
                "Recovered committee differs from the four registered validators")
        schemes = {self.addresses["validator", i]: SCHEMES[i] for i in NODES}
        stake = dict.fromkeys(SCHEMES, 0)
        for address, member in final_roster["members"].items():
            stake[schemes[address]] += member[0]
        require(sum(stake.values()) == final_roster["total_stake"], "Incomplete recovered signing stake")
        self.report["recovered_committee"] = {"height": final["through_height"], "id": final_roster["id"],
                                              "stake_microcredits_by_scheme": stake,
                                              "total_stake_microcredits": final_roster["total_stake"]}
        self.save()
        self.wait_height(max(step["maturity"] for step in self.report["rotations"]), NODES)
        for i in NODES:
            old = self.addresses["legacy", i]
            h = self.call(f"claim_legacy_{i}", "execute", ("legacy", i), ["credits.aleo", "claim_unbond_public", old])
            require(request(f"{APIS[0]}/program/credits.aleo/mapping/unbonding/{old}") is None, "Legacy claim remains")
        self.accounting.finalize(min_height=h)
        self.verify_receipts(self.live_peers)
        tip = min(self.height(i) for i in self.live_peers)
        self.checkpoint(tip, self.live_peers)
        self.report["through_height"] = tip
        self.save()
        require(not (self.work / "ledger-5").exists() and not (self.work / "node-5").exists(),
                "Fresh client requires empty storage")
        self.start(5, "fresh-client")
        self.ready(5)
        self.wait_height(tip, [5])
        heights = {int(h) for h in self.report["checkpoints"]} | {tip}
        agreed = verify_checkpoints(APIS, heights, 900)
        for h, checkpoint in agreed.items():
            prior = self.report["checkpoints"].setdefault(str(h), checkpoint)
            require(prior == checkpoint, f"Recovered checkpoint differs at height {h}")
        self.report["fresh_client_heights"] = sorted(heights)
        self.report["through_height"] = tip
        self.save()

    def run(self):
        require(not (self.work/(self.args.phase+"-evidence.json")).exists(), "Use a fresh phase evidence path")
        self.report["network"] = 1
        self.report["binary_hashes"] = {}
        for name in ("snarkos", "certificate_verifier", "checked_replay"):
            path = getattr(self.args, name)
            if path is not None:
                self.report["binary_hashes"][name] = binary_digest(path)
        self.report["binary_sha256"] = self.report["binary_hashes"]["snarkos"]
        ids = self.live_peers
        try:
            for i in ids:
                self.start(i, self.args.phase)
            for i in ids:
                self.ready(i)
            getattr(self, self.args.phase)()
        except Exception as error:
            self.report["live_failure"] = {"type": type(error).__name__, "message": str(error)}
            self.save()
            raise
        finally:
            self.stop(list(self.nodes))
        if self.args.phase == "handoff":
            try:
                self.report["checked_replay"] = check_replay(self.args.checked_replay, self.work, self.args.genesis,
                                                            self.report, self.work / "signer-replay.json")
                self.save()
            except Exception as error:
                self.report["checked_replay_failure"] = {"type": type(error).__name__, "message": str(error)}
                self.save()
                raise


def binary_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_replay(executable, work, genesis, live, report_path):
    require(live["genesis_hash"] == genesis, "Different live and replay genesis")
    accounts = live["accounts"]
    cmd = [executable, "--genesis", genesis, "--through", str(live["through_height"]),
           "--record-validator-signers", "--report", report_path]
    for i in NODES:
        cmd += ["--snapshot", work / f"ledger-{i}"]
    subprocess.run(cmd, check=True)
    replay = json.loads(report_path.read_text())
    require(replay["genesis_hash"] == genesis and replay["validators_compared"] == 4
            and replay["quorum_blocks_verified"] == live["through_height"], "Incomplete checked replay")
    checkpoints = {row["height"]: row for row in replay["checkpoints"]}
    for h, expected in live["checkpoints"].items():
        require(all(checkpoints[int(h)][k] == v for k, v in expected.items()), f"Replay disagreed at block {h}")

    by_batch = {(row["height"], row["batch_id"]): row for row in replay["validator_signers"]}

    def match(observed, must_lead):
        key = observed["height"], observed["batch_id"]
        actual = by_batch[key]
        require(all(actual[k] == observed[k] for k in ("round", "committee_id", "author"))
                and set(actual["endorsers"]) == set(observed["endorsers"])
                and (not must_lead or actual["leader"]), f"Replay signer mismatch for {key}")

    for rotation in live["rotations"]:
        for kind in ("first_authored", "first_endorsed"):
            match(rotation[kind], True)
        for row in rotation["after_exclusion"]["certificates"]:
            match(row, False)
    overlap_restart = live["rotations"][0]["overlap_restart"]
    for kind in ("first_authored", "first_endorsed"):
        match(overlap_restart[kind], True)
    for row in live["recovered_signers"]["certificates"]:
        match(row, False)
    mixed = live["mixed_window"]
    match(mixed["three_scheme_certificate"], True)
    for row in [*mixed["leaders"].values(), *mixed["endorsers"].values(), *mixed["by_author_scheme"].values()]:
        match(row, True)
    mixed_signers = {accounts[f"{'validator' if i < 2 else 'legacy'}-{i}"] for i in NODES}
    final_signers = {accounts[f"validator-{i}"] for i in NODES}
    origins = {accounts[f"{role}-{i}"]: scheme(role, i) for i in NODES for role in ROLES}
    final_ids = {row["committee"]["id"] for row in checkpoints.values()
                 if len(row["committee"]["members"]) == 4
                 and set(row["committee"]["members"]) == final_signers}
    mixed_leaders, mixed_endorsers, final_leaders, final_endorsers, final_rounds = set(), set(), set(), set(), set()
    recovered_leaders, recovered_endorsers = set(), set()
    three_scheme_certificate = None
    for cert in replay["validator_signers"]:
        author = cert["author"]
        endorsers = set(cert["endorsers"])
        require(author not in endorsers and len(endorsers) == len(cert["endorsers"]), "Repeated certificate signer")
        if mixed["first"] <= cert["height"] <= mixed["last"]:
            if cert["leader"]:
                mixed_leaders.add(author)
            mixed_endorsers.update(endorsers)
            if {origins.get(a) for a in endorsers | {author}} == {"p521", "ml-dsa-65", "legacy"}:
                three_scheme_certificate = cert
        if cert["committee_id"] in final_ids:
            require((endorsers | {author}) <= final_signers, "Unexpected signer after migration")
            final_rounds.add(cert["round"])
            if cert["leader"]:
                final_leaders.add(author)
            final_endorsers.update(endorsers)
            if cert["height"] >= live["after_restart"]:
                if cert["leader"]:
                    recovered_leaders.add(author)
                recovered_endorsers.update(endorsers)
    require(mixed_signers <= mixed_leaders and mixed_signers <= mixed_endorsers and three_scheme_certificate,
            "Missing three-scheme leader or endorsement evidence in the interoperability window")
    require(final_leaders == final_endorsers == final_signers, "Missing fully migrated leader or endorser")
    require(recovered_leaders == recovered_endorsers == final_signers, "Missing signer evidence after restart")
    longest = current = 0
    previous = None
    for round_ in sorted(final_rounds):
        current = current + 1 if previous is not None and round_ == previous + 1 else 1
        longest = max(current, longest)
        previous = round_
    require(longest >= 50, "Missing 50 consecutive fully migrated rounds")
    return {
        "replay_binary_sha256": binary_digest(executable),
        "live_binary_sha256": live["binary_sha256"],
        "height": replay["through_height"],
        "validators_compared": 4,
        "three_scheme_certificate": three_scheme_certificate,
        "mixed_leaders": sorted(mixed_leaders),
        "mixed_endorsers": sorted(mixed_endorsers),
        "final_leaders": sorted(final_leaders),
        "final_endorsers": sorted(final_endorsers),
        "consecutive_final_rounds": longest,
        "recovered_leaders": sorted(recovered_leaders),
        "recovered_endorsers": sorted(recovered_endorsers),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("fund", "signers", "handoff", "replay"))
    p.add_argument("--snarkos", type=Path)
    p.add_argument("--certificate-verifier", type=Path, help="matching verify_devnet_certificate executable")
    p.add_argument("--replay-report", type=Path, help="new JSON output path for replaying a stopped handoff")
    p.add_argument("--preactivation-baseline", type=Path, help="archived preactivation round timings for the same genesis")
    p.add_argument("--checked-replay", type=Path, help="matching checked_ledger_replay executable for the handoff")
    p.add_argument("--work-dir", type=Path, required=True, help="isolated working ledgers, logs and evidence")
    p.add_argument("--keys", type=Path, help="legacy-I, validator-I, delegator-I and withdrawal-I files for I=0..3")
    p.add_argument("--genesis", required=True, help="expected hash of the retained development genesis")
    options = p.parse_args()
    if options.phase == "replay":
        if not options.checked_replay or not options.replay_report:
            p.error("replay requires --checked-replay and a new --replay-report path")
        work = options.work_dir.resolve(strict=True)
        path = options.replay_report.resolve()
        summary = path.with_name(path.stem + "-signers.json")
        if path.exists() or summary.exists():
            p.error("use a fresh replay output path")
        live = json.loads((work / "handoff-evidence.json").read_text())
        result = check_replay(options.checked_replay.resolve(strict=True), work, options.genesis, live, path)
        with summary.open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        p.exit()
    if not options.snarkos or not options.keys:
        p.error("live phases require --snarkos and --keys")
    if options.phase in ("signers", "handoff") and options.certificate_verifier is None:
        p.error("signers and handoff require --certificate-verifier")
    if options.certificate_verifier is not None:
        options.certificate_verifier = options.certificate_verifier.resolve(strict=True)
    if options.phase == "handoff" and options.checked_replay is None:
        p.error("handoff requires --checked-replay")
    if options.checked_replay is not None:
        options.checked_replay = options.checked_replay.resolve(strict=True)
    if options.preactivation_baseline is not None:
        options.preactivation_baseline = options.preactivation_baseline.resolve(strict=True)
    options.snarkos = options.snarkos.resolve(strict=True)
    options.keys = options.keys.resolve(strict=True)
    def interrupt(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    Handoff(options).run()
