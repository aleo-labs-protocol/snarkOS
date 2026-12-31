#!/bin/bash

####################################################
# Partial network upgrade test: a validator that misses the upgrade.
#
# A new consensus version activates at a fixed block height. Validators are expected to upgrade
# before it, one at a time, and test_full_upgrade.sh witnesses that the network behaves well while
# they do. This test witnesses what keeps a validator that misses the upgrade from forking the
# network.
#
# From the activation height, an outdated validator would build blocks that the upgraded
# validators reject, and the upgraded validators would build blocks it rejects: a fork. The
# upgrade monitor prevents it. Every validator announces the consensus schedule of its build when
# it connects. Once validators holding at least a third of the stake (the availability threshold,
# f + 1 of 3f + 1) announce a newer version, an outdated validator knows that the network will
# move to it: with that much stake upgraded, the network cannot activate anything else there. It
# warns, keeps building blocks up to REQUIRED_UPGRADE_SAFETY_MARGIN blocks before the activation
# height, then stops with an error and a record of the required upgrade, so that a restart on the
# same build stops as well. It never builds a block that the upgraded validators lack, so once
# upgraded, it rejoins with the ledger it stopped with; nothing is reset. Below a third of the
# stake, a faulty minority must not be able to stop honest validators, so the warning must not
# appear before the threshold is met. The upgraded validators continue while they hold a quorum of
# the stake, which is why all but one validator upgrade here.
#
# So the test must never witness a fork: a fork, a node past the stop height on the old version,
# or a node that needs its ledger reset is a failure. The steps:
#
# 1. Download the latest snarkOS release source from GitHub and build it.
# 2. Query the latest consensus version of both binaries. If it is the same, succeed early.
# 3. Start the devnet on the release binary, with this build's new consensus version scheduled
#    far enough ahead for the roll below.
# 4. Upgrade every validator but the last one, one at a time, before the activation height. The
#    last validator stays on the release. Once validators holding a third of the stake run the
#    new version, it warns; it keeps building blocks up to REQUIRED_UPGRADE_SAFETY_MARGIN blocks
#    before the activation height, then exits with an error and a record of the required
#    upgrade, holding no block the upgraded validators lack.
# 5. The upgraded validators continue past the activation height on the new version, and agree
#    on the activation block.
# 6. The last validator starts on this build with the ledger it stopped with, removes the
#    record, and rejoins without forking.
#
# test_upgrade_required.sh runs the same scenario with this build on both sides. This test puts
# the latest release in the role of the validator that misses the upgrade.
####################################################

set -eo pipefail  # error on any command failure

# --- Parameters from CLI ---
total_validators=$1
network_id=$2

# Default values if not provided
: "${total_validators:=4}"
# Testnet, where the latest release and this build share a dev genesis.
: "${network_id:=1}"

# Node verbosity
NODE_VERBOSITY=2

# How long each upgraded validator gets to rejoin (seconds).
WAIT_BETWEEN_UPGRADES="${WAIT_BETWEEN_UPGRADES:-60}"
# An outdated validator builds no block from this many blocks before the activation height.
REQUIRED_UPGRADE_SAFETY_MARGIN=100
# A devnet makes about one block every 2 s.
SECONDS_PER_BLOCK=2

# Load shared helpers (is_integer, get_network_name, wait_for_nodes, stop_nodes, ...)
# shellcheck source=SCRIPTDIR/utils.sh
. ./.ci/utils.sh

# Create the log directory
init_log_dir

# Reuse the same target dir for all builds (release + PR) to get incremental builds.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/.ci/target}"
log "Using CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"

SNARKOS_CURRENT_BIN="${SNARKOS_CURRENT_BIN:-snarkos}"

network_name=$(get_network_name "$network_id")
log "Using network: $network_name (ID: $network_id)"

# The validator that misses the upgrade is the last one, so that the upgraded ones form a
# contiguous range.
last_node=$((total_validators-1))
upgraded_port=3030
last_port=$((3030+last_node))
record_file=".node-data-$network_id-$last_node/required-consensus-upgrade"

declare -a PIDS
# When each node started on the current binary, as a Unix epoch timestamp.
declare -a UPGRADED_AT=()

# Logs a failure and exits.
function fail() {
  log "❌ Test failed! $*"
  exit 1
}

# Handler that stops all nodes on shutdown.
# shellcheck disable=SC2329
exit_handler() {
  stop_nodes || true
}

# Install signal handlers.
trap exit_handler EXIT
trap 'echo "Error in $BASH_SOURCE at line $LINENO: \"$BASH_COMMAND\" failed (exit $?)"' ERR

common_flags=(
  --nodisplay "--network=$network_id" "--verbosity=$NODE_VERBOSITY"
  "--dev-num-validators=$total_validators"
)

# Starts validator $2 on the binary $1, logging to $3, with the consensus version heights of that
# binary.
function start_node() {
  local bin="$1"
  local node_index="$2"
  local log_file="$3"

  local flags=( "${common_flags[@]}" "--dev=$node_index" )

  # The set of other validators to connect to.
  local trusted_validators=""
  for ((peer_index = 0; peer_index < total_validators; peer_index++)); do
    if (( peer_index == node_index )); then
      continue
    fi
    if [ -n "$trusted_validators" ]; then
      trusted_validators+=","
    fi
    trusted_validators+="127.0.0.1:$((5000+peer_index))"
  done

  flags+=( --validator "--logfile=$log_file" "--validators=$trusted_validators" )
  if (( node_index == 0 )); then
    flags+=( --metrics --no-dev-txs )
  fi

  local heights_env
  if [ "$bin" = "$SNARKOS_RELEASE_BIN" ]; then
    heights_env="$CONSENSUS_VERSION_HEIGHTS_RELEASE"
  else
    heights_env="$CONSENSUS_VERSION_HEIGHTS_CURRENT"
    flags+=( --auto-migrate-node-data )
  fi

  run_with_prefix "validator-$node_index" env CONSENSUS_VERSION_HEIGHTS="$heights_env" "$bin" start "${flags[@]}"
  PIDS[node_index]=$!
  log "Started validator $node_index with PID ${PIDS[node_index]} using $(basename "$bin") with heights=$heights_env"
}

function stop_node() {
  local node_index="$1"
  local pid="${PIDS[node_index]:-}"

  if [ -z "$pid" ]; then
    return 0
  fi

  if kill -0 "$pid" >/dev/null 2>&1; then
    log "Stopping node index $node_index (PID $pid)…"
    kill "$pid" || true
    local waited=0
    while kill -0 "$pid" >/dev/null 2>&1 && (( waited < 30 )); do
      sleep 1
      waited=$((waited + 1))
    done
    if kill -0 "$pid" >/dev/null 2>&1; then
      log "PID $pid did not exit in time, sending SIGKILL"
      kill -9 "$pid" || true
    fi
  fi
}

# Blocks for up to $3 seconds until validator $1 reaches 5 blocks above $2 and has a gateway
# connection to every other validator.
function wait_for_node_to_rejoin() {
  local node_index="$1"
  local previous_height="$2"
  local duration="${3:-60}"

  # The previous height may be slightly outdated, so require several blocks.
  local target_height=$(( previous_height + 5 ))
  local port=$(( 3030 + node_index ))
  local height=""
  local start next_report=10
  start=$(now)

  log "Waiting up to ${duration}s for node index ${node_index} to reach height ${target_height}..."
  while (( $(elapsed_since "$start") < duration )); do
    height=$(get_block_height_by_port "$port" "$network_name" 5)
    if (is_integer "$height") && (( height >= target_height )); then
      break
    fi
    if (( $(elapsed_since "$start") >= next_report )); then
      log "Node index ${node_index} is at height ${height:-<none>}"
      next_report=$((next_report + 10))
    fi
    sleep 1
  done

  if ! (is_integer "$height") || (( height < target_height )); then
    log "Node index ${node_index} is at height ${height:-<none>}, below ${target_height}, after ${duration}s."
    return 1
  fi

  local remaining=$(( duration - $(elapsed_since "$start") ))
  if (( remaining < 1 )); then
    remaining=1
  fi
  if ! wait_for_bft_connections "$node_index" "$((total_validators - 1))" "$network_name" "$remaining"; then
    return 1
  fi

  log "✅ Node index ${node_index} rejoined at height ${height} after $(elapsed_since "$start")s."
  return 0
}

# Prints the hash of the block at height $2 on the node with the REST port $1, or nothing.
function block_hash() {
  curl -s --max-time 5 "http://$localhost:$1/v2/$network_name/block/$2" | jq -r '.block_hash // empty' 2>/dev/null || true
}

# Fails unless the upgraded validators hold the block with hash $2 at height $1.
function check_no_fork() {
  local height=$1
  local hash=$2
  local upgraded_hash
  upgraded_hash=$(block_hash "$upgraded_port" "$height")
  if [[ -z "$hash" || "$hash" != "$upgraded_hash" ]]; then
    fail "At height $height, validator $last_node holds '$hash' and the upgraded validators '$upgraded_hash'"
  fi
}

# Fails if $1 has an ERROR line, at or after the Unix epoch timestamp $2 if it is set, that
# matches none of the extended regexes in $3. $4 names the log.
function fail_on_unexpected_errors() {
  local log_file=$1
  local since_epoch=$2
  local expected=$3
  local label=$4

  local errors
  errors=$(log_lines_since "$log_file" "$since_epoch" | grep "ERROR" || true)
  if [ -n "$expected" ] && [ -n "$errors" ]; then
    errors=$(grep -vE "$expected" <<< "$errors" || true)
  fi
  if [ -n "$errors" ]; then
    log "❌ Test failed! $label logged unexpected errors:"
    echo "$errors"
    exit 1
  fi
}

########################################
# MAIN
########################################

log "Starting test_partial_upgrade.sh"
log "total_validators=${total_validators}, network_id=${network_id}"
log "WAIT_BETWEEN_UPGRADES=${WAIT_BETWEEN_UPGRADES}"

# 1. Build release snarkos once.
download_and_build_latest_snarkos 0

# 2. Query the latest consensus version of both binaries.
current_schedule=$(query_default_consensus_version "$SNARKOS_CURRENT_BIN" current)
read -r current_consensus_version _ <<< "$current_schedule"
log "Current binary: consensus_version=$current_consensus_version"

release_schedule=$(query_default_consensus_version "$SNARKOS_RELEASE_BIN" release)
read -r release_consensus_version _ <<< "$release_schedule"
log "Release binary: consensus_version=$release_consensus_version"

if [ "$release_consensus_version" = "$current_consensus_version" ]; then
  log "🎉 Consensus version unchanged at $release_consensus_version. Skipping test - success!"
  exit 0
fi
if (( current_consensus_version < release_consensus_version )); then
  fail "This test handles new consensus versions, not $release_consensus_version to $current_consensus_version"
fi
log "Consensus version changes from $release_consensus_version to $current_consensus_version. Proceeding with test..."

# 3. Schedule the new versions. The heights below are those of the first one. The last validator stops REQUIRED_UPGRADE_SAFETY_MARGIN blocks
# before the activation height, and the roll of the other validators must end before that stop
# height: one window of WAIT_BETWEEN_UPGRADES per upgraded validator, after the last height of the
# release schedule, plus slack for the stops and restarts.
heights_release="$(build_consensus_heights "$release_consensus_version")"
stop_height=$(( ${heights_release##*,} + last_node * WAIT_BETWEEN_UPGRADES / SECONDS_PER_BLOCK + 40 ))
activation_height=$((stop_height + REQUIRED_UPGRADE_SAFETY_MARGIN))
export CONSENSUS_VERSION_HEIGHTS_RELEASE="$heights_release"
heights_current="$(extend_consensus_heights "$heights_release" "$activation_height" "$(( current_consensus_version - release_consensus_version ))")"
export CONSENSUS_VERSION_HEIGHTS_CURRENT="$heights_current"
log "Release CONSENSUS_VERSION_HEIGHTS=${CONSENSUS_VERSION_HEIGHTS_RELEASE}"
log "Current CONSENSUS_VERSION_HEIGHTS=${CONSENSUS_VERSION_HEIGHTS_CURRENT}"
log "Validator $last_node must stop before building block $stop_height"

# The activation height and the first new consensus version, in the little-endian encoding of the record.
expected_record="$(printf '%08x' "$activation_height" | sed -E 's/(..)(..)(..)(..)/\4\3\2\1/')$(printf '%04x' "$((release_consensus_version + 1))" | sed -E 's/(..)(..)/\2\1/')"

stop_warning_prefix="This node stops before building block"
stop_warning="$stop_warning_prefix $stop_height, $REQUIRED_UPGRADE_SAFETY_MARGIN blocks before that height"
upgrade_stop="but this build does not schedule it at that height, and must be upgraded"

# Clean up and start all nodes with the release binary.
log "Cleaning dev stores with release binary..."
for ((node_index = 0; node_index < total_validators; node_index++)); do
  "$SNARKOS_RELEASE_BIN" clean "--dev=$node_index" "--network=$network_id"
done

log "Starting $total_validators validator nodes with release binary..."
for ((node_index = 0; node_index < total_validators; node_index++)); do
  start_node "$SNARKOS_RELEASE_BIN" "$node_index" "$log_dir/validator-$node_index.log"
  sleep 1
done

wait_for_nodes "$total_validators" 0 "$network_name" 120

# Block until the release schedule's last version is active.
if ! wait_for_stable_consensus_version 0 "$network_name"; then
  fail "Consensus version did not stabilize within 5 minutes."
fi

# 4. Upgrade every validator but the last one, before the stop height.
# Validators holding the availability threshold of stake, f + 1 of 3f + 1 equal stakes, can
# require an upgrade; fewer cannot.
availability_threshold=$(( (total_validators - 1) / 3 + 1 ))
for ((node_index = 0; node_index < last_node; node_index++)); do
  if (( node_index < availability_threshold )) && grep -q "$stop_warning_prefix" "$log_dir/validator-$last_node.log"; then
    fail "Validator $last_node warned of an upgrade while fewer than $availability_threshold validators ran the new version."
  fi

  previous_height=$(get_block_height "$node_index" "$network_name")
  log "=============================="
  log "Upgrading validator $node_index at height $previous_height"
  log "=============================="
  stop_node "$node_index"
  # Log timestamps have one-second resolution. Wait a second, so that every line the release binary
  # logged falls before the upgrade time.
  sleep 1
  UPGRADED_AT[node_index]=$(epoch_now)
  start_node "$SNARKOS_CURRENT_BIN" "$node_index" "$log_dir/validator-$node_index.log"
  if ! wait_for_node_to_rejoin "$node_index" "$previous_height" "$WAIT_BETWEEN_UPGRADES"; then
    fail "Upgraded validator $node_index did not rejoin."
  fi

  # With the availability threshold on the new version, the release validators warn.
  if (( node_index + 1 == availability_threshold )); then
    log "Waiting for validator $last_node to warn of the upgrade..."
    start=$(now)
    while ! grep -q "$stop_warning_prefix" "$log_dir/validator-$last_node.log"; do
      if (( $(elapsed_since "$start") > 60 )); then
        fail "Validator $last_node did not warn of the upgrade once $availability_threshold validators ran the new version."
      fi
      sleep 1
    done
    if ! grep -q "$stop_warning" "$log_dir/validator-$last_node.log"; then
      fail "Validator $last_node warned of a different stop height: $(grep -m1 "$stop_warning_prefix" "$log_dir/validator-$last_node.log")"
    fi
    log "✅ Validator $last_node warns that it stops before building block $stop_height."
  fi
done

height=$(get_block_height 0 "$network_name" || echo 0)
if ! (is_integer "$height") || (( height >= stop_height - 10 )); then
  fail "The roll ended at height ${height:-<none>}, too close to the stop height $stop_height. Raise the slack."
fi
log "Every validator but $last_node runs the new binary at height $height."

# The last validator keeps building blocks up to the stop height, then exits with an error.
log "Waiting for validator $last_node to stop..."
last_pid=${PIDS[last_node]}
last_height=""
last_hash=""
start=$(now)
max_wait=$(( (stop_height - height) * SECONDS_PER_BLOCK * 2 + 120 ))
while kill -0 "$last_pid" 2>/dev/null; do
  if (( $(elapsed_since "$start") > max_wait )); then
    fail "Validator $last_node did not stop within ${max_wait}s."
  fi
  height=$(get_block_height_by_port "$last_port" "$network_name" 5)
  if [[ -n "$height" ]]; then
    hash=$(block_hash "$last_port" "$height")
    if [[ -n "$hash" ]]; then
      last_height=$height
      last_hash=$hash
    fi
  fi
  sleep 1
done
status=0
wait "$last_pid" || status=$?
log "Validator $last_node exited with status $status at height '$last_height'."
if (( status == 0 )); then
  fail "Validator $last_node exited without an error."
fi
if ! grep -q "$upgrade_stop" "$log_dir/validator-$last_node.log"; then
  fail "Validator $last_node did not log that it must be upgraded."
fi
if [[ -z "$last_height" ]]; then
  fail "Validator $last_node never reported its height."
fi
if (( last_height >= stop_height )); then
  fail "Validator $last_node reached height $last_height, at or past the stop height $stop_height."
fi
if (( last_height < stop_height - 10 )); then
  fail "Validator $last_node stopped at height $last_height, well before the stop height $stop_height."
fi
record=$(od -An -tx1 "$record_file" 2>/dev/null | tr -d ' \n' || true)
if [[ "$record" != "$expected_record" ]]; then
  fail "Validator $last_node recorded '$record' instead of '$expected_record'."
fi
check_no_fork "$last_height" "$last_hash"
log "✅ Validator $last_node stopped before the stop height, recorded the upgrade, and did not fork."

# 5. The upgraded validators continue past the last activation height.
target_height=$(( ${heights_current##*,} + 5 ))
max_wait=$(( (target_height - last_height) * SECONDS_PER_BLOCK * 2 + 120 ))
log "Waiting up to ${max_wait}s for the upgraded validators to reach height $target_height, past the last activation height ${heights_current##*,}..."
if ! wait_for_heights 0 "$last_node" "$target_height" "$network_name" "$max_wait" 5; then
  fail "The upgraded validators did not reach height $target_height."
fi
activation_hash=$(block_hash "$upgraded_port" "$activation_height")
if [[ -z "$activation_hash" ]]; then
  fail "Validator 0 does not serve block $activation_height."
fi
for ((node_index = 0; node_index < last_node; node_index++)); do
  node_version=$(get_consensus_version "$node_index" "$network_name" || echo "")
  if [ "$node_version" != "$current_consensus_version" ]; then
    fail "Validator $node_index is at consensus version ${node_version:-<none>}, expected $current_consensus_version."
  fi
  node_hash=$(block_hash "$((3030 + node_index))" "$activation_height")
  if [ "$node_hash" != "$activation_hash" ]; then
    fail "At the activation height $activation_height, validator $node_index holds '$node_hash' and validator 0 '$activation_hash'."
  fi
done
log "✅ The upgraded validators run consensus version $current_consensus_version past height ${heights_current##*,}, and agree on block $activation_height."

# 6. Once upgraded, the last validator removes the record and rejoins with the ledger it stopped with.
log "Starting validator $last_node with the new binary..."
upgraded_log="$log_dir/validator-$last_node-upgraded.log"
UPGRADED_AT[last_node]=$(epoch_now)
start_node "$SNARKOS_CURRENT_BIN" "$last_node" "$upgraded_log"
rejoin_height=$(( $(get_block_height 0 "$network_name") + 10 ))
if ! wait_for_heights "$last_node" "$total_validators" "$rejoin_height" "$network_name" 900 5; then
  fail "Validator $last_node did not reach height $rejoin_height after its upgrade."
fi
if [[ -f "$record_file" ]]; then
  fail "Validator $last_node kept the record of the required upgrade."
fi
check_no_fork "$rejoin_height" "$(block_hash "$last_port" "$rejoin_height")"
if ! wait_for_bft_connections "$last_node" "$((total_validators - 1))" "$network_name" 60; then
  fail "Validator $last_node did not connect to the other validators."
fi
log "✅ Validator $last_node rejoined at height $rejoin_height without forking."

# Log checks. The release binary may log the certificate sync race error, and may warn of the
# upgrade once it is required. Validator 0's release binary leaks one task from its metrics
# exporter when it stops. The last validator's release binary exits with the upgrade error, and
# leaves tasks running when it does. If a subdag commit is in flight when it stops, it logs that
# the commit failed because the node is shutting down. This build may log none of these.
release_metrics_leak="There are 1 surplus live tasks"
surplus_tasks="There are [0-9]+ surplus live tasks"
stop_commit_error="BFT failed to advance the subdag for round [0-9]+ — Unable to advance to the next block — Node is shutting down\\.$"
for ((node_index = 0; node_index < last_node; node_index++)); do
  node_log="$log_dir/validator-$node_index.log"
  expected="$RELEASE_CERTIFICATE_SYNC_RACE_ERROR|$stop_warning_prefix"
  if (( node_index == 0 )); then
    expected="$expected|$release_metrics_leak"
  fi
  fail_on_unexpected_errors "$node_log" "" "$expected" "Validator $node_index"
  fail_on_unexpected_errors "$node_log" "${UPGRADED_AT[node_index]}" "" "Upgraded validator $node_index"
done
fail_on_unexpected_errors "$log_dir/validator-$last_node.log" "" \
  "$RELEASE_CERTIFICATE_SYNC_RACE_ERROR|$stop_warning_prefix|$upgrade_stop|$surplus_tasks|$stop_commit_error" \
  "Validator $last_node on the release"
fail_on_unexpected_errors "$upgraded_log" "" "" "Upgraded validator $last_node"

log "🎉 Test passed! Validator $last_node stopped before the activation height without forking, the upgraded validators continued, and it rejoined once upgraded."
exit 0
