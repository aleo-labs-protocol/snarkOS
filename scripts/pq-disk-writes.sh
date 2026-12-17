#!/usr/bin/env bash
#
# Runs one cell of pq-proof-padding-devnet.sh and breaks down what each node wrote to disk.
# See "Disk writes" in PQ_PROOF_PADDING.md. It takes that script's settings, with DRAIN defaulting to 90 so
# that compactions settle, and sets PQ_ROCKSDB_STATS_SECS=15 on the nodes. The other storage settings pass through.
# RUN_DIR must be on the disk to measure, not on tmpfs. It keeps the samples, the first validator's RocksDB LOG and
# disk-writes.txt; the ledgers stay until the next run in RUN_DIR.

set -euo pipefail

: "${RUN_DIR:?RUN_DIR is required}"
scripts=$(dirname "$(realpath "$0")")
mkdir -p "$RUN_DIR"
rm -f "$RUN_DIR"/io-*.tsv "$RUN_DIR/sampler.stop" "$RUN_DIR/run.log"

python3 "$scripts/pq-disk-writes-sample.py" "$RUN_DIR" 5 &
sampler=$!
status=0
PQ_ROCKSDB_STATS_SECS=${PQ_ROCKSDB_STATS_SECS:-15} DRAIN=${DRAIN:-90} "$scripts/pq-proof-padding-devnet.sh" || status=$?
touch "$RUN_DIR/sampler.stop"
wait "$sampler"

gzip -c "$(find "$RUN_DIR/ledger-0" -name LOG | head -1)" > "$RUN_DIR/rocksdb-LOG-0.gz"
du -sb "$RUN_DIR"/ledger-* "$RUN_DIR"/node-*.log > "$RUN_DIR/du-final.txt"
find "$RUN_DIR/ledger-0" -type f -printf '%s\t%f\n' > "$RUN_DIR/ledger-files-0.txt"
python3 "$scripts/pq-disk-writes-report.py" "$RUN_DIR" | tee "$RUN_DIR/disk-writes.txt"
exit "$status"
