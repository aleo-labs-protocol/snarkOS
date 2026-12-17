#!/usr/bin/env python3
"""Breaks down what each node of a pq-disk-writes.sh run wrote to disk.

Usage: pq-disk-writes-report.py RUN_DIR
Every figure is cumulative from the node's start to its last `RocksDB writes:` log line, and is also given as
a multiple of the transaction bytes in the measured blocks. The /proc/<pid>/io sample nearest that line is
reconciled against the sum of the parts.
"""
import collections, csv, datetime, gzip, os, re, sys

run = sys.argv[1]
MAPS = {0: "BFT transmissions", 31: "execution proofs", 32: "fee proofs", 82: "BFT transmission certificate IDs"}


def mb(value):
    return f"{value / 1e6:,.0f}"


def log_time(line):
    return datetime.datetime.fromisoformat(line.split()[0].replace("Z", "+00:00")).timestamp()


def read_log(node):
    """Returns the last stats line, as (time, counters, {map: (put, stored)}), and the proposal cache stores."""
    stats, stores = None, []
    for line in open(f"{run}/node-{node}.log", errors="replace"):
        if "RocksDB writes:" in line:
            counters = {key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", line)}
            maps = {int(i): (int(p), int(s)) for i, p, s in re.findall(r"(\d+):(\d+)/(\d+)", line.split("=")[-1])}
            stats = (log_time(line), counters, maps)
        elif m := re.search(r"Storing the proposal cache \((\d+) bytes\)", line):
            stores.append((log_time(line), int(m[1])))
    return stats, stores


blocks = list(csv.DictReader(open(f"{run}/blocks.csv")))
tx_bytes = sum(int(block["transactions_bytes"]) for block in blocks)
times = [int(block["timestamp"]) for block in blocks]
gaps = [b - a for a, b in zip(times, times[1:])]
print(re.search(r"Settings: .*", open(f"{run}/run.log").read())[0])
print(f"{len(blocks)} blocks, {sum(gaps) / len(gaps):.2f} s apart on average and at most {max(gaps)} s, with "
      f"{sum(int(block['transactions']) for block in blocks)} transactions of {mb(tx_bytes)} MB")

samples = collections.defaultdict(list)
for row in csv.DictReader(open(f"{run}/io-samples.tsv"), delimiter="\t"):
    samples[int(row["node"])].append({key: float(value) for key, value in row.items()})
final = {os.path.basename(path): int(size) for size, path in (line.split() for line in open(f"{run}/du-final.txt"))}

for node in sorted(samples):
    stats, stores = read_log(node)
    if stats is None:
        continue
    time, counters, maps = stats
    io = min(samples[node], key=lambda sample: abs(sample["time"] - time))
    written, cancelled = io["write_bytes"], io["cancelled_write_bytes"]
    cache = sum(size for at, size in stores if at <= io["time"])
    parts = {
        "write-ahead log": counters["wal"],
        "flush": counters["flush"],
        "compaction": counters["compact_write"],
        "proposal cache": cache,
        "node log": io["node_log"],
    }
    parts["unexplained"] = written - sum(parts.values())
    print(f"\nnode {node}")
    print(f"  put into RocksDB: {mb(counters['user'])} MB, {counters['user'] / tx_bytes:.2f} x")
    for i, (put, stored) in sorted(maps.items()):
        print(f"    map {i} ({MAPS.get(i, 'other')}): {mb(put)} MB, {put / tx_bytes:.2f} x; "
              f"now about {mb(stored)} MB in table files")
    print(f"  written (/proc write_bytes): {mb(written)} MB, {written / tx_bytes:.2f} x; "
          f"less {mb(cancelled)} MB deleted before writeback: {(written - cancelled) / tx_bytes:.2f} x")
    for name, value in parts.items():
        print(f"    {name:16s}{mb(value):>8s} MB {100 * value / written:5.1f}% {value / tx_bytes:6.2f} x")
    if counters["blob"]:
        print(f"    of flush and compaction, to blob files: {mb(counters['blob'])} MB; "
              f"moved by blob garbage collection: {mb(counters['blob_gc'])} MB")
    ledger = final.get(f"ledger-{node}", 0)
    print(f"  ledger directory after shutdown: {mb(ledger)} MB, {ledger / tx_bytes:.2f} x")

dumps = gzip.open(f"{run}/rocksdb-LOG-0.gz", "rt", errors="replace").read().split("------- DUMPING STATS -------")
print("\nnode 0, RocksDB's last stats dump: Level Files Size Read(GB) Write(GB) W-Amp Comp(cnt) Wblob(GB)")
for line in [dump for dump in dumps if "** Compaction Stats" in dump][-1].splitlines():
    fields = line.split()
    if re.match(r"\s*(L\d|Sum) ", line):
        print("  " + " ".join([fields[0], fields[1], fields[2] + fields[3], fields[5], fields[8], fields[12], fields[17], fields[22]]))
    elif line.startswith(("Cumulative stall", "Blob file count")):
        print("  " + line)

disk = [sample["disk_sectors_written"] for sample in samples[0]]
net = sum(rows[-1]["write_bytes"] - rows[-1]["cancelled_write_bytes"] for rows in samples.values())
print(f"\nThe block device took {mb((disk[-1] - disk[0]) * 512)} MB while sampled; "
      f"the nodes' write_bytes less cancelled sum to {mb(net)} MB.")
