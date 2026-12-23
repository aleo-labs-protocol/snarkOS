#!/usr/bin/env bash
#
# Runs one cell of the proof-padding load test on a local development network: 4 validators and a client
# from genesis, a pool of pre-proved `transfer_public` transactions submitted at a target rate with padding
# applied at submit time, and a second client that joins from genesis during the load and must sync to the tip.
# See PQ_PROOF_PADDING.md.
#
# Needs a `snarkos` built with `--features dev-network,metrics`, and a pool and funding file from
# `snarkos developer pq-load prove`. Settings, all from the environment:
#   RUN_DIR            Directory for ledgers, logs and results (required). Its ledgers are deleted first.
#   POOL, FUNDING      The pool and funding files (required).
#   SNARKOS            The binary (default: snarkos on PATH).
#   TPS, DURATION      Target rate and seconds of load (default 2 and 120).
#   EXEC_PROOF_SIZE, FEE_PROOF_SIZE  Bytes each proof is padded to at submit time (default 0: unpadded).
#   PADDING_KIND       field or bytes (default field).
#   PORT_OFFSET        Added to every default dev port, to keep clear of other devnets (default 200).
#   START_HEIGHT       Height to reach before the load, past the last dev consensus version (default 30).
#   LATE_CLIENT_AFTER  Seconds into the load to start the second client (default DURATION / 2).
#   DRAIN              Seconds to wait after the load for the last transactions to confirm (default 30).
#   SYNC_TIMEOUT       Seconds to wait for the second client to reach the tip (default 600).
#   RESTART_VALIDATOR  A validator to stop and start again on its ledger at the end (default: none). The run
#                      then reports how long it took to answer REST, to reach the tip and whether it certifies.
#   RESTART_WATCH      Seconds to count the restarted validator's certified batches for (default 30).
# The nodes inherit PQ_PROOF_PADDING_DECODE, PQ_VERIFY_EXTRA_US_EXECUTION, PQ_VERIFY_EXTRA_US_FEE,
# PQ_ROUTER_BLOCK_RESPONSE_MAX_MIB, PQ_GATEWAY_MAX_FRAME_MIB, PQ_ROCKSDB_BLOB_MIN_SIZE, PQ_ROCKSDB_BLOB_GC,
# PQ_ROCKSDB_STATS_SECS, PQ_BFT_SPLIT_CERTIFICATE_IDS, PQ_ROCKSDB_BFT_COLUMN_FAMILY, PQ_ROCKSDB_BFT_BLOB_MIN_SIZE,
# PQ_ROCKSDB_BFT_BLOB_GC, PQ_BFT_FLUSH_AFTER_REMOVE_SECS, PQ_ROCKSDB_MAX_TOTAL_WAL_MIB and PQ_PROPOSAL_CACHE_SPLIT.

set -euo pipefail

: "${RUN_DIR:?RUN_DIR is required}"
: "${POOL:?POOL is required}"
: "${FUNDING:?FUNDING is required}"
: "${SNARKOS:=snarkos}"
: "${TPS:=2}"
: "${DURATION:=120}"
: "${EXEC_PROOF_SIZE:=0}"
: "${FEE_PROOF_SIZE:=0}"
: "${PADDING_KIND:=field}"
: "${PORT_OFFSET:=200}"
: "${START_HEIGHT:=30}"
: "${LATE_CLIENT_AFTER:=$((DURATION / 2))}"
: "${DRAIN:=30}"
: "${SYNC_TIMEOUT:=600}"
: "${RESTART_WATCH:=30}"

NUM_VALIDATORS=4
CLIENT=4
LATE_CLIENT=5
POOL=$(realpath "$POOL")
FUNDING=$(realpath "$FUNDING")
SNARKOS=$(command -v "$SNARKOS")

router_port() { echo $((4130 + PORT_OFFSET + $1)); }
bft_port() { echo $((5000 + PORT_OFFSET + $1)); }
rest_port() { echo $((3030 + PORT_OFFSET + $1)); }
metrics_port() { echo $((9000 + PORT_OFFSET + $1)); }
rest_url() { echo "http://127.0.0.1:$(rest_port "$1")"; }

join() { local IFS=,; echo "$*"; }

mkdir -p "$RUN_DIR"
cd "$RUN_DIR"
rm -rf ledger-* data-* ./*.log ./*.csv metrics-*.txt cpu-*.txt late-client.*
log() { echo "[$(date +%T)] $*" | tee -a run.log; }

declare -A PIDS=()
stop_nodes() {
  [[ -f late-client.pid ]] && PIDS[$LATE_CLIENT]=$(cat late-client.pid)
  for pid in "${PIDS[@]}"; do kill -INT "$pid" 2>/dev/null || true; done
  for pid in "${PIDS[@]}"; do
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
  done
}
trap stop_nodes EXIT

start_node() {
  local index=$1 role=$2
  shift 2
  "$SNARKOS" start --nodisplay --nobanner --network 0 --verbosity 1 \
    --dev "$index" --dev-num-validators "$NUM_VALIDATORS" "$role" --no-dev-txs \
    --node "0.0.0.0:$(router_port "$index")" --rest "127.0.0.1:$(rest_port "$index")" --rest-rps 100000 --nojwt \
    --metrics --metrics-ip "127.0.0.1:$(metrics_port "$index")" \
    --ledger-storage "ledger-$index" --node-data-storage "data-$index" --logfile "node-$index.log" "$@" \
    >> "stdout-$index.log" 2>&1 &
  PIDS[$index]=$!
  log "Started node $index ($role) with PID ${PIDS[$index]}"
}

height_of() { curl -sf "$(rest_url "$1")/v2/mainnet/block/height/latest" || echo -1; }

# Reads a process's user and system CPU time, in clock ticks.
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }
record_cpu() {
  local label=$1
  for index in "${!PIDS[@]}"; do echo "$index $(cpu_ticks "${PIDS[$index]}")"; done | sort -n > "cpu-$label.txt"
  date +%s.%N >> "cpu-$label.txt"
}

log "Settings: TPS=$TPS DURATION=$DURATION EXEC_PROOF_SIZE=$EXEC_PROOF_SIZE FEE_PROOF_SIZE=$FEE_PROOF_SIZE" \
  "PADDING_KIND=$PADDING_KIND PQ_PROOF_PADDING_DECODE=${PQ_PROOF_PADDING_DECODE:-} " \
  "PQ_VERIFY_EXTRA_US_EXECUTION=${PQ_VERIFY_EXTRA_US_EXECUTION:-} PQ_VERIFY_EXTRA_US_FEE=${PQ_VERIFY_EXTRA_US_FEE:-}" \
  "PQ_ROUTER_BLOCK_RESPONSE_MAX_MIB=${PQ_ROUTER_BLOCK_RESPONSE_MAX_MIB:-} PQ_GATEWAY_MAX_FRAME_MIB=${PQ_GATEWAY_MAX_FRAME_MIB:-}"

client_routers=$(join "127.0.0.1:$(router_port $CLIENT)" "127.0.0.1:$(router_port $LATE_CLIENT)")
validator_routers=()
for v in $(seq 0 $((NUM_VALIDATORS - 1))); do validator_routers+=("127.0.0.1:$(router_port "$v")"); done

start_validator() {
  local v=$1 others=()
  for w in $(seq 0 $((NUM_VALIDATORS - 1))); do [[ $w != "$v" ]] && others+=("127.0.0.1:$(bft_port "$w")"); done
  start_node "$v" --validator --bft "0.0.0.0:$(bft_port "$v")" --validators "$(join "${others[@]}")" --peers "$client_routers"
}
for v in $(seq 0 $((NUM_VALIDATORS - 1))); do start_validator "$v"; done
start_node $CLIENT --client --peers "$(join "${validator_routers[@]}")"

log "Waiting for height $START_HEIGHT..."
until (( $(height_of 0) >= START_HEIGHT )); do sleep 2; done
log "Reached height $(height_of 0)."

endpoints=()
for v in $(seq 0 $((NUM_VALIDATORS - 1))) $CLIENT; do endpoints+=("$(rest_url "$v")"); done

log "Funding the senders..."
"$SNARKOS" developer pq-load submit --network 0 --pool "$POOL" --funding "$FUNDING" --endpoints "$(rest_url 0)" \
  --tps 1 --duration 0 --log funding.csv | tee -a run.log

start_height=$(height_of 0)
record_cpu before
log "Starting the load at height $start_height."
(
  sleep "$LATE_CLIENT_AFTER"
  echo "[$(date +%T)] Starting the late client." >> run.log
  "$SNARKOS" start --nodisplay --nobanner --network 0 --verbosity 1 \
    --dev $LATE_CLIENT --dev-num-validators "$NUM_VALIDATORS" --client \
    --node "0.0.0.0:$(router_port $LATE_CLIENT)" --rest "127.0.0.1:$(rest_port $LATE_CLIENT)" --rest-rps 100000 --nojwt \
    --metrics --metrics-ip "127.0.0.1:$(metrics_port $LATE_CLIENT)" --peers "$(join "${validator_routers[@]}")" \
    --ledger-storage "ledger-$LATE_CLIENT" --node-data-storage "data-$LATE_CLIENT" --logfile "node-$LATE_CLIENT.log" \
    > "stdout-$LATE_CLIENT.log" 2>&1 &
  echo $! > late-client.pid
  date +%s > late-client.start
) &
late_starter=$!

"$SNARKOS" developer pq-load submit --network 0 --pool "$POOL" --endpoints "$(join "${endpoints[@]}")" \
  --tps "$TPS" --duration "$DURATION" --execution-proof-size "$EXEC_PROOF_SIZE" --fee-proof-size "$FEE_PROOF_SIZE" \
  --kind "$PADDING_KIND" --log submit.csv | tee -a run.log
log "Load done; draining for $DRAIN s."
sleep "$DRAIN"
wait "$late_starter"
PIDS[$LATE_CLIENT]=$(cat late-client.pid)
end_height=$(height_of 0)
record_cpu after
for index in "${!PIDS[@]}"; do curl -sf "http://127.0.0.1:$(metrics_port "$index")/metrics" > "metrics-$index.txt" || true; done

log "Waiting for the late client to reach height $end_height..."
deadline=$(( $(date +%s) + SYNC_TIMEOUT ))
until (( $(height_of $LATE_CLIENT) >= end_height )) || (( $(date +%s) > deadline )); do sleep 2; done
late_height=$(height_of $LATE_CLIENT)
log "Late client at height $late_height of $end_height, $(( $(date +%s) - $(cat late-client.start) )) s after it started."
curl -sf "http://127.0.0.1:$(metrics_port $LATE_CLIENT)/metrics" > "metrics-$LATE_CLIENT.txt" || true

log "Measuring blocks $start_height to $end_height..."
"$SNARKOS" developer pq-load measure --network 0 --endpoint "$(rest_url 0)" --from "$start_height" --to "$end_height" \
  --submitted submit.csv --output blocks.csv | tee -a run.log

ticks=$(getconf CLK_TCK)
seconds=$(echo "$(tail -1 cpu-after.txt) - $(tail -1 cpu-before.txt)" | bc)
command join <(head -n -1 cpu-before.txt) <(head -n -1 cpu-after.txt) | awk -v t="$ticks" -v d="$seconds" \
  '{printf "node %s: %.1f CPU seconds over %.0f s (%.2f cores)\n", $1, ($3-$2)/t, d, ($3-$2)/t/d}' | tee -a run.log

if [[ -n "${RESTART_VALIDATOR:-}" ]]; then
  v=$RESTART_VALIDATOR
  since() { echo "$(date +%s.%N) - $1" | bc | xargs printf '%.1f'; }
  certified() { curl -sf "http://127.0.0.1:$(metrics_port "$v")/metrics" | awk '$1 == "snarkos_bft_primary_certified_batches" {print $2}'; }
  cp "node-$v.log" "node-$v.before-restart.log"
  log "Stopping validator $v at height $(height_of "$v")."
  mark=$(date +%s.%N)
  kill -INT "${PIDS[$v]}"
  wait "${PIDS[$v]}" || true
  log "Validator $v stopped after $(since "$mark") s; starting it again in 20 s."
  sleep 20
  mark=$(date +%s.%N)
  start_validator "$v"
  until (( $(height_of "$v") >= 0 )); do sleep 0.2; done
  log "Validator $v answered REST after $(since "$mark") s, at height $(height_of "$v") of $(height_of 0)."
  deadline=$(( $(date +%s) + SYNC_TIMEOUT ))
  until (( $(height_of "$v") >= $(height_of 0) )) || (( $(date +%s) > deadline )); do sleep 1; done
  log "Validator $v at height $(height_of "$v") of $(height_of 0) after $(since "$mark") s."
  before=$(certified)
  sleep "$RESTART_WATCH"
  log "Validator $v certified $(( $(certified) - ${before:-0} )) batches in the next $RESTART_WATCH s, and is at height $(height_of "$v") of $(height_of 0)."
fi
log "Done."
