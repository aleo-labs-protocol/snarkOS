#!/usr/bin/env python3
"""Samples the disk-write counters of every node of a pq-proof-padding-devnet.sh run.

Usage: pq-disk-writes-sample.py RUN_DIR [INTERVAL_SECONDS]
Runs until RUN_DIR/sampler.stop exists. Writes, in RUN_DIR:
  io-samples.tsv  per node and sample: /proc/<pid>/io, the sizes of the node's log, ledger files (by kind) and
                  node data, and the sectors written to the block device that holds RUN_DIR;
  io-threads.tsv  per node, every third sample: /proc/<pid>/task/*/io summed by thread name.
"""
import collections, glob, os, re, subprocess, sys, time

run_dir = sys.argv[1]
interval = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0
device = subprocess.run(["findmnt", "-no", "SOURCE", "-T", run_dir], capture_output=True, text=True).stdout.strip()
disk_stat = f"/sys/class/block/{os.path.basename(device)}/stat"


def pids():
    out = {}
    try:
        for line in open(f"{run_dir}/run.log"):
            if m := re.search(r"Started node (\d+) .* PID (\d+)", line):
                out[int(m[1])] = int(m[2])
        out[5] = int(open(f"{run_dir}/late-client.pid").read())
    except (FileNotFoundError, ValueError):
        pass
    return out


def read_io(path):
    try:
        return {key: int(value) for key, value in (line.strip().split(": ") for line in open(path))}
    except OSError:
        return None


def allocated(root):
    """Returns the allocated bytes under `root`, by kind of file."""
    kinds = collections.Counter()
    paths = [root] if os.path.isfile(root) else (os.path.join(d, f) for d, _, files in os.walk(root) for f in files)
    for path in paths:
        try:
            size = os.stat(path).st_blocks * 512
        except FileNotFoundError:
            continue
        ext = os.path.splitext(path)[1]
        kinds[{".sst": "sst", ".blob": "blob", ".log": "wal"}.get(ext, "other")] += size
    return kinds


samples = open(f"{run_dir}/io-samples.tsv", "a")
threads = open(f"{run_dir}/io-threads.tsv", "a")
if samples.tell() == 0:
    samples.write("time\tnode\twrite_bytes\tcancelled_write_bytes\twchar\tnode_log\tledger_sst\tledger_blob\t"
                  "ledger_wal\tledger_other\tnode_data\tdisk_sectors_written\n")
    threads.write("time\tnode\tthread\twrite_bytes\tcancelled_write_bytes\n")
count = 0
while not os.path.exists(f"{run_dir}/sampler.stop"):
    now = time.time()
    try:
        disk = int(open(disk_stat).read().split()[6])
    except OSError:
        disk = 0
    for node, pid in sorted(pids().items()):
        if (io := read_io(f"/proc/{pid}/io")) is None:
            continue
        ledger = allocated(f"{run_dir}/ledger-{node}")
        log = sum(sum(allocated(f"{run_dir}/{name}-{node}.log").values()) for name in ("node", "stdout"))
        data = sum(allocated(f"{run_dir}/data-{node}").values())
        samples.write(f"{now:.1f}\t{node}\t{io['write_bytes']}\t{io['cancelled_write_bytes']}\t{io['wchar']}\t{log}\t"
                      f"{ledger['sst']}\t{ledger['blob']}\t{ledger['wal']}\t{ledger['other']}\t{data}\t{disk}\n")
        if count % 3 == 0:
            by_name = collections.defaultdict(lambda: [0, 0])
            for task in glob.glob(f"/proc/{pid}/task/*"):
                task_io = read_io(f"{task}/io")
                try:
                    name = re.sub(r"[-:]?\d+$", "", open(f"{task}/comm").read().strip())
                except OSError:
                    continue
                if task_io:
                    by_name[name][0] += task_io["write_bytes"]
                    by_name[name][1] += task_io["cancelled_write_bytes"]
            for name, (written, cancelled) in sorted(by_name.items()):
                if written or cancelled:
                    threads.write(f"{now:.1f}\t{node}\t{name}\t{written}\t{cancelled}\n")
    samples.flush()
    threads.flush()
    count += 1
    time.sleep(max(0, interval - (time.time() - now)))
