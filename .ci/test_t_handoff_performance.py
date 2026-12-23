"""Observe fixed windows in an already running four-validator handoff."""

import argparse
import calendar
import hashlib
import json
import math
import os
import platform
import re
import stat
import statistics
import subprocess
import time
from pathlib import Path

from test_t_transfers import request


WINDOW_ROUNDS = 20
TIMING_LIMIT_MULTIPLIER = 3
OBSERVER = 4
TIMING_NODE = 2
TRANSFER_ACTIVATION_HEIGHT = 120
STAKING_ACTIVATION_HEIGHT = 240
PREACTIVATION_START_HEIGHT = 50
TIMING_API = f"http://127.0.0.1:{3030 + TIMING_NODE}/v2/testnet"
ROUND_START = re.compile(
    rb"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z[^\r\n]*\bStarting round (\d+)\.\.\."
)
ADVANCED_BLOCK = re.compile(rb"\bAdvanced to block (\d+) at round (\d+) - (ab1[0-9a-z]+)\b")
ROCKSDB_NUMBERED_FILE = re.compile(r"\d+\.(?:sst|ldb|log|blob|dbtmp)")
TRANSPARENT_OPERATORS = {"baseline": (), "mixed": (0, 1), "final": tuple(range(4))}


def _round_start(line):
    match = ROUND_START.match(line)
    if match is None:
        return None
    timestamp, fraction, round_ = match.groups()
    seconds = calendar.timegm(time.strptime(timestamp.decode(), "%Y-%m-%dT%H:%M:%S"))
    instant_ns = seconds * 1_000_000_000 + int((fraction or b"").ljust(9, b"0"))
    timestamp = timestamp + (b"." + fraction if fraction else b"") + b"Z"
    return {"round": int(round_), "utc": timestamp.decode(), "unix_ns": instant_ns}


def _elapsed_ms(starts):
    if len(starts) != WINDOW_ROUNDS + 1:
        raise ValueError(f"Expected {WINDOW_ROUNDS + 1} round starts")
    elapsed = []
    for start, end in zip(starts, starts[1:]):
        if end["round"] != start["round"] + 1 or end["unix_ns"] <= start["unix_ns"]:
            raise ValueError("Round starts must be consecutive with increasing timestamps")
        elapsed.append((end["unix_ns"] - start["unix_ns"]) / 1_000_000)
    return elapsed


def _timing_ms(elapsed):
    return {"mean": statistics.fmean(elapsed), "p99": sorted(elapsed)[math.ceil(0.99 * len(elapsed)) - 1],
            "max": max(elapsed)}


def _advanced_block(raw, line_number):
    match = ADVANCED_BLOCK.search(raw)
    if match is None:
        return None
    height, round_, block_hash = match.groups()
    return {"height": int(height), "round": int(round_), "block_hash": block_hash.decode(),
            "source_line": line_number, "raw_line": raw.decode()}


def extract_preactivation_baseline(log_path, manifest_path):
    """Select the first twenty intervals after the archived node stabilized at height 50."""
    source = log_path.read_bytes()
    manifest_data = manifest_path.read_bytes()
    manifest = json.loads(manifest_data)
    build = manifest["pinned_run"]["build"]
    first_block = last_block = None
    starts = []
    for line_number, raw in enumerate(source.splitlines(), 1):
        block = _advanced_block(raw, line_number)
        if first_block is None:
            if block is not None and block["height"] == PREACTIVATION_START_HEIGHT:
                first_block = last_block = block
            continue
        if block is not None:
            last_block = block
        event = _round_start(raw)
        if event is None:
            continue
        if starts and event["round"] == starts[-1]["round"]:
            continue
        starts.append({**event, "source_line": line_number, "raw_line": raw.decode()})
        if len(starts) == WINDOW_ROUNDS + 1:
            break

    elapsed = _elapsed_ms(starts)
    if first_block is None or not PREACTIVATION_START_HEIGHT <= last_block["height"] < TRANSFER_ACTIVATION_HEIGHT:
        raise ValueError("The predeclared window did not complete before transparent transfer activation")
    return {
        "schema_version": 1,
        "node": TIMING_NODE,
        "genesis_hash": manifest["devnet"]["genesis_hash"],
        "transfer_activation_height": TRANSFER_ACTIVATION_HEIGHT,
        "selection": "First 20 consecutive log intervals after the archived node reports finalizing block 50",
        "source": {
            "log_path": str(log_path.resolve()), "log_sha256": hashlib.sha256(source).hexdigest(),
            "manifest_path": str(manifest_path.resolve()), "manifest_sha256": hashlib.sha256(manifest_data).hexdigest(),
            "node_revision": build["node_revision"], "vm_revision": build["vm_revision"],
            "binary_sha256": build["binary_sha256"], "rustc": build["rustc"],
        },
        "start_after_block": first_block,
        "last_committed_block": last_block,
        "round_starts": starts,
        "round_interval_ms": elapsed,
        "timing_ms": _timing_ms(elapsed),
        "p99_method": "nearest rank",
    }


def _preactivation_comparison(handoff, observed_max):
    path = getattr(handoff.args, "preactivation_baseline", None)
    if path is None:
        return {"status": "unmeasured", "reason": "No original preactivation round-start evidence was supplied"}

    data = json.loads(Path(path).read_bytes())
    if data["schema_version"] != 1 or data["node"] != TIMING_NODE or data["genesis_hash"] != handoff.args.genesis:
        raise RuntimeError("The preactivation timing evidence does not match node 2 and this handoff genesis")
    source = data["source"]
    for key, digits in (("log_sha256", 64), ("binary_sha256", 64), ("node_revision", 40), ("vm_revision", 40)):
        if re.fullmatch(f"[0-9a-f]{{{digits}}}", source[key]) is None:
            raise ValueError(f"Invalid source metadata in preactivation timing evidence: {key}")
    starts = data["round_starts"]
    for event in starts:
        parsed = _round_start(event["raw_line"].encode())
        if parsed is None or any(event[key] != parsed[key] for key in parsed):
            raise ValueError("The recorded preactivation timestamp does not match its raw log line")
    elapsed = _elapsed_ms(starts)
    start_block, end_block = data["start_after_block"], data["last_committed_block"]
    if (start_block["height"] != PREACTIVATION_START_HEIGHT or
            not start_block["height"] <= end_block["height"] < TRANSFER_ACTIVATION_HEIGHT or
            not start_block["source_line"] < starts[0]["source_line"] or
            not start_block["source_line"] <= end_block["source_line"] < starts[-1]["source_line"] or
            any(b["source_line"] <= a["source_line"] for a, b in zip(starts, starts[1:]))):
        raise ValueError("The supplied preactivation sample does not match the predeclared block-50 window")

    genesis = request(f"{TIMING_API}/block/0")
    if genesis["block_hash"] != handoff.args.genesis:
        raise RuntimeError("The current node's genesis does not match the preactivation baseline")
    for expected in (start_block, end_block):
        if expected != _advanced_block(expected["raw_line"].encode(), expected["source_line"]):
            raise ValueError("The supplied preactivation block does not match its raw log line")
        current = request(f"{TIMING_API}/block/{expected['height']}")
        meta = current["header"]["metadata"]
        if (current["block_hash"], meta["height"], meta["round"]) != (expected["block_hash"], expected["height"], expected["round"]):
            raise RuntimeError(f"The current ledger does not contain preactivation ancestor block {expected['height']}")

    mean = statistics.fmean(elapsed)
    threshold = TIMING_LIMIT_MULTIPLIER * mean
    return {
        "status": "measured",
        "cohorts": "Historical M1 log and current handoff, with a common genesis and verified ancestor blocks",
        "evidence_path": str(path),
        "source": source,
        "first_round": starts[0]["round"],
        "last_round": starts[-1]["round"],
        "ancestor_height": end_block["height"],
        "ancestor_hash": end_block["block_hash"],
        "preactivation_mean_ms": mean,
        "threshold_ms": threshold,
        "observed_max_ms": observed_max,
        "passes": observed_max <= threshold,
    }


def _loopback_bytes():
    for line in Path("/proc/net/dev").read_text().splitlines():
        name, _, counters = line.partition(":")
        if name.strip() == "lo":
            fields = counters.split()
            return {"rx_bytes": int(fields[0]), "tx_bytes": int(fields[8])}
    raise RuntimeError("Missing loopback counters in this network namespace")


def _storage_bytes(path):
    rocksdb = all_files = raced = 0

    def walk_error(error):
        if not isinstance(error, FileNotFoundError):
            raise error

    if not path.is_dir():
        raise RuntimeError(f"Missing live ledger storage at {path}")
    for directory, _, files in os.walk(path, onerror=walk_error):
        for name in files:
            try:
                metadata = (Path(directory) / name).lstat()
            except FileNotFoundError:
                raced += 1
                continue
            if not stat.S_ISREG(metadata.st_mode):
                continue
            all_files += metadata.st_size
            if (name in {"CURRENT", "IDENTITY", "LOCK", "LOG"} or
                    name.startswith(("LOG.old.", "MANIFEST-", "OPTIONS-")) or
                    ROCKSDB_NUMBERED_FILE.fullmatch(name)):
                rocksdb += metadata.st_size
    return {"rocksdb_file_bytes": rocksdb, "ledger_file_bytes": all_files, "files_removed_during_scan": raced}


def _machine():
    model = next((line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                  if line.startswith("model name")), platform.processor())
    mem_info = Path("/proc/meminfo").read_text().splitlines()
    memory_kib = int(next(line.split()[1] for line in mem_info if line.startswith("MemTotal:")))
    memory_limit = Path("/sys/fs/cgroup/memory.max")
    return {
        "host": platform.node(),
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "cpu_model": model,
        "logical_cpus": os.cpu_count(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "system_memory_bytes": memory_kib * 1024,
        "cgroup_memory_max": memory_limit.read_text().strip() if memory_limit.exists() else None,
        "python": platform.python_version(),
    }


def _check_processes(handoff, processes, log_path):
    if Path(handoff.log_paths[TIMING_NODE]) != log_path:
        raise RuntimeError("Node 2 changed logfiles during performance sampling")
    for node, process in processes.items():
        if handoff.nodes.get(node) is not process or process.poll() is not None:
            raise RuntimeError(f"Node {node} stopped or restarted during performance sampling")


def _boundary(handoff, event):
    counter_time_ns = time.time_ns()
    loopback = _loopback_bytes()
    storage_start_ns = time.time_ns()
    storage = {str(node): _storage_bytes(handoff.work / f"ledger-{node}") for node in range(OBSERVER + 1)}
    storage_end_ns = time.time_ns()
    return {
        "round": event["round"],
        "round_start_utc": event["utc"],
        "committed_height": handoff.height(TIMING_NODE),
        "loopback_sample_unix_ns": counter_time_ns,
        "loopback_sample_delay_ms": (counter_time_ns - event["unix_ns"]) / 1_000_000,
        "storage_scan_start_unix_ns": storage_start_ns,
        "storage_scan_end_unix_ns": storage_end_ns,
        "loopback": loopback,
        "storage": storage,
    }


def _observe_window(handoff, processes, log_path):
    deadline = time.monotonic() + 300
    starts = []
    gaps = 0
    with log_path.open("rb") as log:
        opened_file = os.fstat(log.fileno())
        log.seek(0, os.SEEK_END)
        while time.monotonic() < deadline:
            _check_processes(handoff, processes, log_path)
            offset = log.tell()
            line = log.readline()
            if not line.endswith(b"\n"):
                current_file = log_path.stat()
                if (not os.path.samestat(opened_file, current_file) or current_file.st_size < offset):
                    raise RuntimeError("Node 2 log was replaced or truncated during performance sampling")
                log.seek(offset)
                time.sleep(0.025)
                continue
            event = _round_start(line)
            if event is None:
                continue
            if starts and event["round"] <= starts[-1]["round"]:
                # A sync update can log a round that the certificate path already started.
                continue
            if starts and event["round"] != starts[-1]["round"] + 1:
                starts.clear()
                gaps += 1
            if not starts:
                first = _boundary(handoff, event)
            starts.append(event)
            if len(starts) == WINDOW_ROUNDS + 1:
                last = _boundary(handoff, event)
                _check_processes(handoff, processes, log_path)
                if not os.path.samestat(opened_file, log_path.stat()):
                    raise RuntimeError("Node 2 log was replaced during performance sampling")
                return starts, first, last, gaps
    raise TimeoutError("Node 2 did not log 20 consecutive live round intervals within 300 seconds")


def _run_oracle(verifier, value, *options):
    payload = json.dumps(value, separators=(",", ":"))
    start_ns = time.perf_counter_ns()
    output = subprocess.check_output([verifier, *options], input=payload, text=True, timeout=60)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000
    return json.loads(output), elapsed_ms


def _wire_samples(handoff, phase, first, last):
    expected_t = {handoff.addresses["validator", i] for i in TRANSPARENT_OPERATORS[phase]}
    expected_legacy = {handoff.addresses["legacy", i] for i in range(4) if i not in TRANSPARENT_OPERATORS[phase]}
    anchor_heights = []
    first_anchor = None
    for height in range(first["committed_height"], last["committed_height"] + 1):
        block = request(f"{TIMING_API}/block/{height}")
        if block["header"]["metadata"]["height"] != height:
            raise RuntimeError(f"REST returned the wrong block for height {height}")
        subdag = block["authority"].get("subdag")
        if subdag is None:
            continue
        rounds = subdag["subdag"]
        anchor_round = max(map(int, rounds))
        if not first["round"] <= anchor_round < last["round"]:
            continue
        anchor, = rounds[str(anchor_round)]
        cutoff, roster_height, roster = handoff.historical_committee(height, anchor_round)
        if set(roster["members"]) != expected_t | expected_legacy:
            raise RuntimeError(f"{phase} window contains a different historical signer roster at {height}")
        if roster["id"] != anchor["batch_header"]["committee_id"]:
            raise RuntimeError(f"Wrong historical committee for performance anchor at {height}")
        anchor_heights.append({"height": height, "round": anchor_round, "block_hash": block["block_hash"]})
        if first_anchor is None:
            first_anchor = (anchor_heights[-1], block, anchor, cutoff, roster_height, roster)
    if first_anchor is None:
        raise RuntimeError(f"No finalized anchor in the measured {phase} round window")
    witness, block, anchor, cutoff, roster_height, roster = first_anchor
    verifier = handoff.args.certificate_verifier
    verified, verify_ms = _run_oracle(
        verifier, {"genesis": handoff.args.genesis, "committee": roster, "certificate": anchor}
    )
    if (verified["batch_id"] != anchor["batch_header"]["batch_id"] or verified["round"] != witness["round"] or
            verified["committee_id"] != roster["id"] or verified["signing_stake"] < verified["quorum"]):
        raise RuntimeError(f"Invalid verified performance anchor at {witness['height']}")
    block_bytes, block_oracle_ms = _run_oracle(verifier, block, "--block-wire-size")
    header_bytes = verified["header_bytes"]
    certificate_bytes = verified["certificate_bytes"]
    if not 0 < header_bytes < certificate_bytes < block_bytes:
        raise RuntimeError(f"Inconsistent canonical wire sizes at {witness['height']}")
    return {
        "anchor_heights": anchor_heights,
        "checked_anchor": {
            **witness,
            "lookback_round": cutoff,
            "roster_height": roster_height,
            "verified": verified,
            "block_bytes": block_bytes,
            "certificate_verifier_wall_ms": verify_ms,
            "block_wire_size_oracle_wall_ms": block_oracle_ms,
        },
        "oracle_timing_scope": "Subprocess startup, JSON decoding and canonical wire checks outside the round window",
    }


def observe_performance(handoff, phase):
    """Return a node-2 timing and resource sample from a stable live handoff phase."""
    if phase not in TRANSPARENT_OPERATORS:
        raise ValueError(f"Unknown performance phase {phase!r}")
    baseline = handoff.report.get("performance", {}).get("baseline")
    if phase != "baseline" and baseline is None:
        raise RuntimeError("Store the baseline performance sample before measuring mixed or final signing")
    if any(node not in handoff.nodes for node in range(OBSERVER + 1)):
        raise RuntimeError("All four validators and observer 4 must be live before performance sampling")
    processes = {node: handoff.nodes[node] for node in range(OBSERVER + 1)}
    log_path = Path(handoff.log_paths[TIMING_NODE])
    if not log_path.name.endswith("-node-2.log"):
        raise RuntimeError(f"Expected node 2's current process log, got {log_path}")
    starts, first, last, gaps = _observe_window(handoff, processes, log_path)
    elapsed = _elapsed_ms(starts)
    timing = _timing_ms(elapsed)
    loopback_delta = {key: last["loopback"][key] - value for key, value in first["loopback"].items()}
    if min(loopback_delta.values()) < 0:
        raise RuntimeError("Loopback counters reset during the measured window")
    storage_growth = {
        node: {
            "rocksdb_file_bytes": last["storage"][node]["rocksdb_file_bytes"] - begin["rocksdb_file_bytes"],
            "ledger_file_bytes": last["storage"][node]["ledger_file_bytes"] - begin["ledger_file_bytes"],
        }
        for node, begin in first["storage"].items()
    }
    comparison = None
    baseline_mean = timing["mean"] if phase == "baseline" else baseline["timing_ms"]["mean"]
    baseline_height = first["committed_height"] if phase == "baseline" else baseline["start"]["committed_height"]
    max_threshold = TIMING_LIMIT_MULTIPLIER * baseline_mean
    if phase != "baseline":
        ratios = {metric: value / baseline["timing_ms"][metric] for metric, value in timing.items()}
        within_limit = {metric: ratio <= TIMING_LIMIT_MULTIPLIER for metric, ratio in ratios.items()}
        comparison = {
            "limit": TIMING_LIMIT_MULTIPLIER,
            "ratios": ratios,
            "within_limit": within_limit,
            "all_metrics_within_limit": all(within_limit.values()),
        }
    retained_limit = {
        "observed_max_ms": timing["max"],
        "threshold_ms": max_threshold,
        "passes": timing["max"] <= max_threshold,
        "baseline_mean_ms": baseline_mean,
        "baseline_first_committed_height": baseline_height,
        "staking_activation_height": STAKING_ACTIVATION_HEIGHT,
        "baseline_at_or_after_staking_activation": baseline_height >= STAKING_ACTIVATION_HEIGHT,
    }
    preactivation = _preactivation_comparison(handoff, timing["max"])
    if phase == "final":
        mixed = handoff.report["performance"].get("mixed")
        if mixed is None:
            raise RuntimeError("Store the mixed performance sample before comparing the final phase")
        observed_max = max(timing["max"], mixed["timing_ms"]["max"])
        for gate in (retained_limit, preactivation):
            if "threshold_ms" in gate:
                gate["mixed_or_final"] = {
                    "observed_max_ms": observed_max,
                    "threshold_ms": gate["threshold_ms"],
                    "passes": observed_max <= gate["threshold_ms"],
                }
    return {
        "phase": phase,
        "machine": _machine(),
        "node": TIMING_NODE,
        "node_pid": processes[TIMING_NODE].pid,
        "logfile": str(log_path),
        "round_intervals": WINDOW_ROUNDS,
        "discarded_windows_with_round_gaps": gaps,
        "round_starts": starts,
        "round_interval_ms": elapsed,
        "timing_ms": timing,
        "p99_method": "nearest rank",
        "start": first,
        "end": last,
        "loopback_delta": loopback_delta,
        "loopback_scope": "Whole network namespace, including consensus, sync and REST traffic",
        "storage_growth_by_node": storage_growth,
        "total_rocksdb_file_growth_bytes": sum(row["rocksdb_file_bytes"] for row in storage_growth.values()),
        "storage_scope": "Logical file lengths; compaction and file removal can reduce totals",
        "wire_samples": _wire_samples(handoff, phase, first, last),
        "comparison_to_baseline": comparison,
        "maximum_vs_three_times_legacy_mean": retained_limit,
        "preactivation_baseline_comparison": preactivation,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract the archived preactivation baseline from node 2")
    parser.add_argument("--preactivation-log", type=Path, required=True)
    parser.add_argument("--preactivation-manifest", type=Path, required=True)
    parser.add_argument("--preactivation-output", type=Path, required=True)
    args = parser.parse_args()
    evidence = extract_preactivation_baseline(args.preactivation_log, args.preactivation_manifest)
    args.preactivation_output.write_text(json.dumps(evidence, indent=2) + "\n")
