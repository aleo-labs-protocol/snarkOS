"""Reconcile the four-validator network-1 handoff from committed blocks and REST mappings."""

import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from test_t_staking import (
    ACTIVATION, CREDIT, DELEGATION, DELAY, SELF_BOND, committed_blocks, compact, field, integer, require,
)
from test_t_transfers import credits_call, ACTIVATION_HEIGHT, confirmed, mapping_key, request, verify_checkpoints, wait_for


LEGACY = "credits.aleo"
TRANSPARENT = "transparent"


def account_kind(address):
    mapping_key(address)
    return LEGACY if len(address) == 63 else TRANSPARENT

OPERATORS = range(4)
ROLES = ("legacy", "validator", "delegator", "withdrawal")
MAPPINGS = ("account", "bonded", "unbonding", "withdraw", "delegated", "committee")
STARTING_SUPPLY = 1_500_000_000 * CREDIT
MIN_VALIDATOR_STAKE = 10_000_000 * CREDIT
M1_LAST_HEIGHT = 203


def future_arguments(transition, function):
    require(transition["program"] == LEGACY and transition["function"] == function,
            f"Expected {LEGACY}/{function}")
    output = transition["outputs"][-1]
    prefix = f"{{program_id:{LEGACY},function_name:{function},arguments:["
    value = compact(output["value"])
    require(output["type"] == "future" and value.startswith(prefix) and value.endswith("]}"),
            f"Missing {function} finalize arguments")
    return value[len(prefix):-2].split(",")


def public_fee(transaction):
    transition = transaction["fee"]["transition"]
    payer, total = future_arguments(transition, "fee_public")
    base, priority = (integer(x["value"], "u64") for x in transition["inputs"][:2])
    require(base + priority == integer(total, "u64"),
            "Public fee inputs disagree with finalize arguments")
    return payer, base, priority


class HandoffAccounting:
    """Replay fixture transactions and reward credits up to each common finalized snapshot."""

    def __init__(self, apis, addresses, calls, *, genesis_hash, timeout=180):
        self.apis = list(apis)
        require(len(self.apis) == 4 and len(set(self.apis)) == 4
                and all(api.endswith("/v2/testnet") for api in self.apis), "Expected four network-1 validator APIs")
        require(set(addresses) == {(role, i) for role in ROLES for i in OPERATORS}
                and len(set(addresses.values())) == 16, "Expected four distinct sets of fixture addresses")
        self.addresses = addresses
        self.keys = {address: (account_kind(address), compact(key)) for address in addresses.values()
                     for program, key in [mapping_key(address)]}
        self.typed = {(program, key): address for address, (program, key) in self.keys.items()}
        self.legacy = {addresses["legacy", i] for i in OPERATORS}
        self.validators = self.legacy | {addresses["validator", i] for i in OPERATORS}
        self.stakers = self.validators | {addresses["delegator", i] for i in OPERATORS}
        require(all((program == LEGACY) == (address in self.legacy)
                    for address, (program, _) in self.keys.items()), "Fixture address pools do not match their roles")
        self.calls = calls
        self.timeout = timeout
        self.funding = {}
        for i in OPERATORS:
            deposits = [("validator", i, 1_000), ("delegator", i, 75_000_100 if i == 0 else 150_000_100)]
            if i:
                deposits.append(("delegator", 0, 25_000_000))
            for role, recipient, amount in deposits:
                self.funding[f"fund_{i}_{role}_{recipient}"] = (
                    addresses["legacy", i], addresses[role, recipient], amount * CREDIT)
        self.staking = {f"{step}_{i}": (step, i) for step in ("prebond", "register", "unbond_legacy", "claim_legacy")
                        for i in OPERATORS}
        self.evidence = {"network": 1, "genesis_hash": genesis_hash, "tolerance_microcredits": 0,
                         "opening": {}, "checkpoints": {}, "blocks": [], "calls": {}, "rotations": {},
                         "pre_handoff_payments": {}}
        self.checked = {}
        self.height = 0
        self.last_hash = genesis_hash
        self.pending = {}
        self.credited = Counter()
        self.fees = Counter()
        self.net_transfers = Counter()
        self.ratified = Counter()
        self.remainder = Counter()
        self.private_genesis = 0
        self._open_genesis()

    def _open_genesis(self):
        block = request(self.apis[0] + "/block/0")
        metadata = block["header"]["metadata"]
        require(block["block_hash"] == self.last_hash and metadata["height"] == 0 and metadata["network"] == 1,
                "Accounting genesis does not match the network-1 fixture")
        genesis, = block["ratifications"]
        self.accounts = dict(genesis["public_balances"])
        self.bonds = {staker: (validator, amount)
                      for staker, (validator, _, amount) in genesis["bonded_balances"].items()}
        self.withdraw = {staker: withdrawal for staker, (_, withdrawal, _) in genesis["bonded_balances"].items()}
        self.members = {address: (is_open, commission)
                        for address, (_, is_open, commission) in genesis["committee"]["members"].items()}
        require(genesis["type"] == "genesis"
                and set(self.accounts) == set(self.bonds) == set(self.members) == self.legacy
                and all(staker == validator for staker, (validator, _) in self.bonds.items())
                and all(0 <= commission <= 100 for _, commission in self.members.values())
                and set(self.withdraw.values()) <= self.legacy, "Expected four legacy genesis self-bonds")
        self._check_committee(genesis["committee"], metadata)
        self.supply = sum(self.accounts.values()) + sum(amount for _, amount in self.bonds.values())
        require(self.supply == STARTING_SUPPLY, "Wrong opening protocol supply")
        for tx in block["transactions"]:
            require(tx["status"] == "accepted" and tx["type"] == "execute", "Unexpected genesis transaction")
            transaction = tx["transaction"]
            transition, = transaction["execution"]["transitions"]
            payer, amount = future_arguments(transition, "transfer_public_to_private")
            amount = integer(amount, "u64")
            self._debit(payer, amount)
            self.private_genesis += amount
            if "fee" in transaction:
                fee_payer, base, priority = public_fee(transaction)
                self._charge(fee_payer, base, priority)
        self.opening = self._pool_totals()
        self.evidence["opening"] = {
            "height": 0, "pools": self.opening, "public_balances": self.accounts.copy(),
            "private_genesis_microcredits": self.private_genesis, "genesis_fees_microcredits": sum(self.fees.values()),
            "ratified_supply_microcredits": STARTING_SUPPLY, "post_genesis_supply_microcredits": self.supply,
        }

    def _debit(self, payer, amount):
        require(payer in self.keys and type(amount) is int and 0 <= amount <= self.accounts.get(payer, 0),
                f"Invalid debit of {amount} from {payer}")
        self.accounts[payer] -= amount

    def _charge(self, payer, base, priority):
        require(all(type(amount) is int and amount >= 0 for amount in (base, priority)), "Invalid public fee")
        self._debit(payer, base + priority)
        self.fees[payer] += base + priority
        self.supply -= base + priority

    def _payment(self, payer, recipient, amount, function, accepted):
        if recipient not in self.keys:
            program, key = mapping_key(recipient)
            self.keys[recipient] = (account_kind(recipient), compact(key))
            self.typed[self.keys[recipient]] = recipient
        sender_pool = self.keys[payer][0]
        recipient_pool = self.keys[recipient][0]
        require(function == "transfer_public" and (sender_pool, recipient_pool) ==
                (account_kind(payer), account_kind(recipient)), "Payment uses the wrong address pools")
        if accepted:
            self._debit(payer, amount)
            self.accounts[recipient] = self.accounts.get(recipient, 0) + amount
            self.net_transfers[sender_pool] -= amount
            self.net_transfers[recipient_pool] += amount
        return {"function": function, "recipient": recipient, "amount": amount}

    def _delegated(self):
        totals = Counter()
        for validator, amount in self.bonds.values():
            totals[validator] += amount
        return totals

    def _check_committee(self, roster, metadata):
        delegates = self._delegated()
        expected = {address: (delegates[address], is_open, commission)
                    for address, (is_open, commission) in self.members.items()}
        actual = {address: tuple(state) for address, state in roster["members"].items()}
        require(actual == expected
                and roster["total_stake"] == sum(row[0] for row in expected.values())
                and roster["starting_round"] == metadata["round"], f"Wrong committee at height {metadata['height']}")

    def _proofless_call(self, label, body, height, outcome):
        payer = body["signer"]
        function = body["function"]
        if label is None:
            require(function == "transfer_public" and ACTIVATION_HEIGHT <= height <= M1_LAST_HEIGHT,
                    f"Unsupported pre-handoff history at height {height}")
            return self._payment(payer, body["recipient"], body["amount"], function, outcome == "accepted")
        if outcome == "rejected":
            return {"function": function}
        amount = body["amount"]
        if label in self.funding:
            sender, recipient, expected_amount = self.funding[label]
            require((function, payer, body["recipient"], amount)
                    == ("transfer_public", sender, recipient, expected_amount),
                    f"Wrong funding intent for {label}")
            return self._payment(payer, recipient, amount, function, True)

        step, i = self.staking[label]
        validator = self.addresses["validator", i]
        delegator = self.addresses["delegator", i]
        withdrawal = self.addresses["withdrawal", i]
        require(height >= ACTIVATION and payer not in self.bonds and payer not in self.withdraw,
                f"Unexpected existing stake or inactive staking at {label}")
        if step == "prebond":
            require((function, payer, body["validator"], body["withdrawal"], amount)
                    == ("bond_public", delegator, validator, delegator, DELEGATION),
                    f"Wrong prebond intent for {label}")
            require(validator not in self.members and len(self.members) == 4,
                    f"Wrong committee before {label}")
        else:
            require(step == "register" and (function, payer, body["withdrawal"], amount, body["commission"])
                    == ("bond_validator", validator, withdrawal, SELF_BOND, 0),
                    f"Wrong registration intent for {label}")
            prior = {self.addresses["validator" if operator < i else "legacy", operator] for operator in OPERATORS}
            require(self.bonds.get(delegator) == (validator, DELEGATION) and set(self.members) == prior,
                    f"Wrong overlap before {label}")
            self.members[validator] = (True, 0)
            self.evidence["rotations"][str(i)] = {
                "registration_height": height, "validator": validator, "delegator": delegator,
                "validator_withdrawal": withdrawal, "delegator_withdrawal": delegator,
                "self_principal": SELF_BOND, "delegator_principal": DELEGATION,
            }
        self._debit(payer, amount)
        self.bonds[payer] = (validator, amount)
        self.withdraw[payer] = body["withdrawal"]
        return {"function": function, "validator": validator, "withdrawal": body["withdrawal"], "amount": amount}

    def _legacy_action(self, label, transaction, height, payer):
        step, i = self.staking[label]
        old = self.addresses["legacy", i]
        transition, = transaction["execution"]["transitions"]
        rotation = self.evidence["rotations"][str(i)]
        if step == "unbond_legacy":
            caller, staker, requested = future_arguments(transition, "unbond_public")
            require(caller == payer == self.withdraw[old] and staker == old and len(self.members) == 5
                    and rotation["validator"] in self.members, f"Wrong retirement intent for {label}")
            validator, amount = self.bonds[old]
            requested = integer(requested, "u64")
            require(validator == old and 0 <= amount - requested < MIN_VALIDATOR_STAKE,
                    f"Expected full validator removal at {label}")
            del self.members[old]
            del self.bonds[old]
            maturity = height + DELAY
            self.pending[old] = (amount, maturity)
            details = {"legacy_staker": old, "legacy_withdrawal": self.withdraw[old], "requested": requested,
                       "unbonded": amount, "maturity": maturity, "removal_height": height}
        else:
            staker, = future_arguments(transition, "claim_unbond_public")
            require(step == "claim_legacy" and staker == old and payer in self.legacy,
                    f"Wrong claim intent for {label}")
            amount, maturity = self.pending[old]
            require(height >= maturity and old not in self.bonds, f"Claim before full withdrawal maturity at {label}")
            recipient = self.withdraw.pop(old)
            del self.pending[old]
            self.accounts[recipient] = self.accounts.get(recipient, 0) + amount
            details = {"claimed": amount, "claim_height": height, "claim_payer": payer, "claim_recipient": recipient}
        rotation.update(details)
        return {"function": transition["function"], **details}

    def _apply(self, label, tx, height):
        outcome = tx["status"]
        transaction = tx["transaction"]
        if tx["type"] == "proofless_execution":
            body = credits_call(transaction)
            require(body["network"] == 1 and body["genesis"] == self.evidence["genesis_hash"],
                    f"Wrong proof-less network or genesis for {label}")
            payer, base, priority = body["signer"], body["base_fee"], body["priority_fee"]
            self._charge(payer, base, priority)
            action = self._proofless_call(label, body, height, outcome)
        else:
            require(tx["type"] == "execute", f"Non-fixture transaction type for {label}")
            payer, base, priority = public_fee(transaction)
            self._charge(payer, base, priority)
            action = self._legacy_action(label, transaction, height, payer) if outcome == "accepted" else {}
        return {"payer": payer, "base_fee": base, "priority_fee": priority, "status": outcome, **action}

    def _reward(self, reward):
        totals = self._delegated()
        active_stake = sum(totals[validator] for validator in self.members)
        capped = {validator: totals[validator] for validator in self.members if totals[validator] > active_stake // 4}
        credited = {}
        skipped = Counter()
        for staker, (validator, amount) in self.bonds.items():
            if validator not in self.members:
                continue
            share = reward * amount // active_stake
            if validator in capped:
                skipped[validator] += share
            elif share:
                credited[staker] = share
        for staker, share in credited.items():
            validator, amount = self.bonds[staker]
            self.bonds[staker] = (validator, amount + share)
        self.credited.update(credited)
        rounding = reward - sum(credited.values()) - sum(skipped.values())
        require(rounding >= 0, "Distributed reward exceeds ratification")
        self.remainder.update({"reward_cap": sum(skipped.values()), "rounding": rounding})
        return {"credited": credited, "capped_stake": capped, "cap_skipped": dict(skipped), "rounding": rounding}

    def _receipts(self, height):
        pending = {}
        for label, call in self.calls.items():
            if call["height"] > height or label in self.evidence["calls"]:
                continue
            require(label in self.funding or label in self.staking or call.get("status") == "rejected",
                    f"Unexpected fixture operation {label}")
            txid = call["id"]
            receipt = confirmed(self.apis[0], txid)
            require(receipt is not None and receipt["block_height"] == call["height"]
                    and receipt["block_hash"] == call.get("hash", call.get("block_hash"))
                    and receipt["transaction"]["status"] == call.get("status", "accepted"),
                    f"Receipt mismatch for {label} ({txid})")
            committed_id = receipt["transaction"]["transaction"]["id"]
            require(committed_id not in pending and txid not in self.checked, f"Repeated receipt for {label}")
            reason = None
            if receipt["transaction"]["status"] == "rejected":
                reason = request(f"{self.apis[0]}/transaction/rejected/{txid}/reason")
                require(reason is not None, f"Missing rejection reason for {label}")
            pending[committed_id] = (label, txid, receipt, reason)
        return pending

    def _replay(self, height):
        pending = self._receipts(height)
        changed = {}
        for block in committed_blocks(self.apis[0], self.height + 1, height):
            header = block["header"]
            metadata = header["metadata"]
            h = metadata["height"]
            require(block["previous_hash"] == self.last_hash and metadata["network"] == 1,
                    f"Wrong block chain at height {h}")
            require("solutions" not in block["solutions"], f"Unexpected puzzle solutions at height {h}")
            rewards = {entry["type"]: entry["amount"] for entry in block["ratifications"]}
            require(set(rewards) == {"block_reward", "puzzle_reward"} and len(block["ratifications"]) == 2,
                    f"Unexpected ratifications at height {h}")
            self.ratified.update(rewards)
            self.supply += sum(rewards.values())
            self.remainder["undistributed_puzzle"] += rewards["puzzle_reward"]
            labels = []
            fees = 0
            for tx in block["transactions"]:
                committed_id = tx["transaction"]["id"]
                if committed_id in pending:
                    label, txid, receipt, reason = pending.pop(committed_id)
                else:
                    require(h <= M1_LAST_HEIGHT and tx["type"] == "proofless_execution",
                            f"Untracked transaction {committed_id} at height {h}")
                    label, txid = None, committed_id
                    receipt = confirmed(self.apis[0], txid)
                    require(receipt is not None and txid not in self.checked,
                            f"Missing or repeated receipt for {txid}")
                    reason = None
                    if tx["status"] == "rejected":
                        reason = request(f"{self.apis[0]}/transaction/rejected/{txid}/reason")
                        require(reason is not None and [op["type"] for op in tx["finalize"]] == ["update_key_value"],
                                f"Expected a fee-only pre-handoff rejection for {txid}")
                require((receipt["block_height"], receipt["block_hash"], receipt["transaction"])
                        == (h, block["block_hash"], tx), f"Receipt is absent from its committed block for {txid}")
                action = self._apply(label, tx, h)
                records = self.evidence["pre_handoff_payments"] if label is None else self.evidence["calls"]
                call = records[txid if label is None else label] = {
                    "id": txid, "committed_id": committed_id, "height": h, "hash": block["block_hash"],
                    "finalize_root": header["finalize_root"], **action,
                }
                if reason is not None:
                    call["rejection_reason"] = reason
                self.checked[txid] = receipt
                labels.append((label, call))
                fees += action["base_fee"] + action["priority_fee"]
            allocation = self._reward(rewards["block_reward"])
            if labels:
                roster = request(f"{self.apis[0]}/committee/{h}")
                self._check_committee(roster, metadata)
                for label, call in labels:
                    call["committee"] = roster
                    if label in self.staking:
                        call.update({"bonded": self.bonds.copy(), "pending": self.pending.copy(),
                                     "withdraw": self.withdraw.copy()})
                changed[h] = roster
            self.evidence["blocks"].append({
                "height": h, "hash": block["block_hash"], "round": metadata["round"],
                **rewards, "fees": fees, **allocation,
            })
            self.height = h
            self.last_hash = block["block_hash"]
        require(not pending, f"Receipts missing at height {height}: {list(pending)}")
        return changed

    def _mapping_snapshot(self, api, min_height):
        height = request(api + "/block/height/latest")
        if height < min_height:
            return None
        queries = []
        for (program, key), address in self.typed.items():
            if program == TRANSPARENT and height < ACTIVATION_HEIGHT:
                continue
            mappings = ["account"]
            if address in self.stakers:
                mappings.extend(("bonded", "unbonding", "withdraw"))
            if address in self.validators:
                mappings.extend(("delegated", "committee"))
            queries.extend((program, mapping, key) for mapping in mappings)

        def read(query):
            program, mapping, key = query
            return request(f"{api}/program/credits.aleo/mapping/{mapping}/{quote(key, safe='')}?metadata=true")

        with ThreadPoolExecutor(max_workers=8) as pool:
            rows = list(pool.map(read, queries))
        if any(row["height"] != height for row in rows):
            return None
        pools = {program: {mapping: {} for mapping in MAPPINGS} for program in (LEGACY, TRANSPARENT)}
        for (program, mapping, key), row in zip(queries, rows):
            if row["data"] is not None:
                pools[program][mapping][key] = compact(row["data"])
        return (height, pools) if request(api + "/block/height/latest") == height else None

    def _snapshot(self, min_height):
        def common():
            with ThreadPoolExecutor(max_workers=len(self.apis)) as pool:
                states = list(pool.map(lambda api: self._mapping_snapshot(api, min_height), self.apis))
            if any(state is None for state in states) or len({state[0] for state in states}) != 1:
                return None
            require(all(state == states[0] for state in states), f"Validator accounting mismatch at {states[0][0]}")
            return states[0]
        return wait_for("a common finalized accounting snapshot on all validators", common, self.timeout)

    def _read_mappings(self, raw):
        result = {mapping: {} for mapping in MAPPINGS}
        for program, mappings in raw.items():
            for mapping, entries in mappings.items():
                for key, value in entries.items():
                    address = self.typed[program, key]
                    if mapping in ("account", "delegated"):
                        decoded = integer(value, "u64")
                    elif mapping == "bonded":
                        validator = re.search(r"\bvalidator:([^}]+?),microcredits:", value)
                        require(validator is not None, f"No bonded validator for {address}")
                        decoded = (self.typed[program, validator[1]], field(value, "microcredits", "u64"))
                    elif mapping == "unbonding":
                        decoded = (field(value, "microcredits", "u64"), field(value, "height", "u32"))
                    elif mapping == "withdraw":
                        decoded = self.typed[program, value]
                    else:
                        opened = re.search(r"\bis_open:(true|false)\b", value)
                        require(opened is not None, f"Missing open flag for {address}")
                        decoded = (opened[1] == "true", field(value, "commission", "u8"))
                    result[mapping][address] = decoded
        return result

    def _pool_totals(self, actual=None):
        accounts = self.accounts if actual is None else actual["account"]
        bonds = self.bonds if actual is None else actual["bonded"]
        pending = self.pending if actual is None else actual["unbonding"]
        totals = {}
        for program in (LEGACY, TRANSPARENT):
            totals[program] = {
                "account": sum(amount for address, amount in accounts.items() if self.keys[address][0] == program),
                "bonded": sum(amount for address, (_, amount) in bonds.items() if self.keys[address][0] == program),
                "unbonding": sum(amount for address, (amount, _) in pending.items()
                                 if self.keys[address][0] == program),
            }
        return totals

    def checkpoint(self, label, min_height=0):
        """Save one common-tip reconciliation and all newly committed block allocations."""
        require(label not in self.evidence["checkpoints"], f"Repeated accounting checkpoint {label}")
        changed = self._replay(M1_LAST_HEIGHT) if self.height < M1_LAST_HEIGHT else {}
        height, raw = self._snapshot(max(self.height, min_height))
        changed.update(self._replay(height))
        checkpoints = verify_checkpoints(self.apis, [height, *changed], self.timeout,
                                         {txid: receipt for txid, receipt in self.checked.items()
                                          if receipt["block_height"] == height or receipt["block_height"] in changed})
        for call in (*self.evidence["pre_handoff_payments"].values(), *self.evidence["calls"].values()):
            if call["height"] in changed:
                call["state_root"] = checkpoints[call["height"]]["state_root"]
        tip = request(f"{self.apis[0]}/block/{height}")
        require(checkpoints[height]["block_hash"] == tip["block_hash"] == self.last_hash,
                f"Accounting block mismatch at {height}")
        metadata = tip["header"]["metadata"]
        roster = request(f"{self.apis[0]}/committee/{height}")
        self._check_committee(roster, metadata)
        for peer in self.apis[1:]:
            for h, expected_roster in {**changed, height: roster}.items():
                require(request(f"{peer}/committee/{h}") == expected_roster, f"Validator committee mismatch at {h}")

        actual = self._read_mappings(raw)
        expected = {"account": self.accounts, "bonded": self.bonds, "unbonding": self.pending,
                    "withdraw": self.withdraw, "delegated": dict(self._delegated()), "committee": self.members}
        for mapping, values in actual.items():
            require(values == expected[mapping],
                    f"{mapping} mismatch at {label}, height {height}: expected {expected[mapping]}, got {values}")
        if label == "opening":
            require(self.funding.keys() <= self.evidence["calls"].keys()
                    and all(self.evidence["calls"][call]["status"] == "accepted" for call in self.funding),
                    "Funded opening requires all eleven accepted M3 deposits")
            for i in OPERATORS:
                require(actual["account"].get(self.addresses["validator", i], 0) > SELF_BOND
                        and actual["account"].get(self.addresses["delegator", i], 0) > DELEGATION
                        and actual["account"].get(self.addresses["legacy", i], 0) > 0,
                        f"Insufficient opening principal or fee float for operator {i}")
        totals = self._pool_totals(actual)
        flows = {}
        for program, pool in totals.items():
            fees = sum(amount for address, amount in self.fees.items() if self.keys[address][0] == program)
            if program == LEGACY:
                fees -= self.evidence["opening"]["genesis_fees_microcredits"]
            credited = sum(amount for address, amount in self.credited.items() if self.keys[address][0] == program)
            measured = sum(pool.values()) - sum(self.opening[program].values())
            unaccounted = measured - self.net_transfers[program] - credited + fees
            require(unaccounted == 0, f"{program} has {unaccounted} unaccounted microcredits at {height}")
            flows[program] = {"measured_change": measured, "net_transfers": self.net_transfers[program],
                              "credited_rewards": credited, "confirmed_fees": fees, "unaccounted": unaccounted}
        measured_supply = sum(sum(pool.values()) for pool in totals.values()) + self.private_genesis
        supply_residual = self.supply - measured_supply - sum(self.remainder.values())
        require(supply_residual == 0, f"Protocol supply differs by {supply_residual} microcredits at {height}")
        row = {
            "height": height, "round": metadata["round"], **checkpoints[height], "committee": roster,
            "mappings": actual, "pools": totals, "flows": flows, "private_genesis_microcredits": self.private_genesis,
            "protocol_supply": {"ratified_supply": self.supply, "measured_holdings": measured_supply,
                                "ratified_rewards": dict(self.ratified), "fees": sum(self.fees.values()),
                                "distribution_gap": dict(self.remainder), "unaccounted": supply_residual},
        }
        opening = self.evidence["checkpoints"].get("opening")
        if opening is not None:
            row["since_funded_opening"] = {
                program: {field: amount - opening["flows"][program][field] for field, amount in flow.items()}
                for program, flow in flows.items()
            }
        self.evidence["checkpoints"][label] = row
        return row

    def finalize(self, min_height=0):
        """Require the complete funding, registration, legacy exit and claim lifecycle."""
        row = self.checkpoint("final", min_height)
        accepted = {label for label, call in self.evidence["calls"].items() if call["status"] == "accepted"}
        require(set(self.funding) | set(self.staking) == accepted, "Incomplete handoff accounting lifecycle")
        validators = {self.addresses["validator", i] for i in OPERATORS}
        require(set(self.members) == validators and not self.pending and self.legacy.isdisjoint(self.withdraw),
                "Final committee or legacy claim cleanup mismatch")
        for i in OPERATORS:
            rotation = self.evidence["rotations"][str(i)]
            require(rotation["unbonded"] == rotation["claimed"]
                    and rotation["legacy_withdrawal"] == rotation["claim_recipient"],
                    f"Legacy claim mismatch for operator {i}")
        self.evidence["passed"] = True
        return row
