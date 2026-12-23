#!/bin/bash

####################################################
# Runs a devnet of four validators through a deployment freeze and a thaw (ARC-0048). The dev
# consensus heights put the freeze version, V24, at block 27, and V25, from which a `protocol_vote`
# built-in transaction carries the votes, at block 28.
#
# 1. Validators 0, 1 and 2 sign a freeze vote with `snarkos account sign`, `tally` checks the
#    signatures, and `submit` sends them in a built-in transaction, paid by validator 3.
# 2. A deployment is turned away (HTTP 422) while the freeze waits out FREEZE_DELAY, and again once
#    it is in force.
# 3. A thaw passes the same way, and the same deployment is then accepted.
# Throughout, the validators keep building blocks and agree on them.
####################################################

set -eo pipefail

network_id=0
total_validators=4
NODE_VERBOSITY=2
# The block at which the dev consensus heights activate the freeze version. Nodes accept a
# submission from the block after it.
activation_height=27
# The freeze lasts long enough that the thaw, not the end of the freeze, lifts it.
freeze_duration=2000

# shellcheck source=SCRIPTDIR/utils.sh
. ./.ci/utils.sh

network_name=$(get_network_name "$network_id")
endpoint="http://$localhost:3030"
work_dir=$(mktemp -d)
program_name="freeze_probe.aleo"

# Logs a failure and exits.
function fail() {
  log "⛔️ $*"
  exit 1
}

function exit_handler() {
  stop_nodes
  rm -rf "$work_dir"
}

init_log_dir
trap exit_handler EXIT

common_flags=(
  --nodisplay --nobanner --noupdater "--network=$network_id" "--verbosity=$NODE_VERBOSITY"
  "--dev-num-validators=$total_validators" "--dev-num-clients=0"
)

for index in $(seq 0 $((total_validators-1))); do
  snarkos clean "--dev=$index" "--network=$network_id"
  run_with_prefix "validator-$index" snarkos start "${common_flags[@]}" "--dev=$index" --validator \
    "--logfile=$log_dir/validator-$index.log" "--rest=$localhost:$((3030+index))" --no-dev-txs
  PIDS[index]=$!
  sleep 1
done

wait_for_nodes "$total_validators" 0 "$network_name" 180
for index in $(seq 0 $((total_validators-1))); do
  wait_for_bft_connections "$index" $((total_validators-1)) "$network_name" || fail "Validator $index did not connect"
done
log "✅ All validators are connected"

# Prints the latest height of validator 0.
function height() {
  get_block_height_by_port 3030 "$network_name" 5
}

# Prints the hash of the block at height $2 on the validator with the REST port $1, or nothing.
function block_hash() {
  curl -s --max-time 5 "http://$localhost:$1/v2/$network_name/block/$2" | jq -r '.block_hash // empty' 2>/dev/null || true
}

# Fails unless every validator holds the same block at height $1.
function check_no_fork() {
  local expected hash
  expected=$(block_hash 3030 "$1")
  [[ -n "$expected" ]] || fail "Validator 0 has no block $1"
  for index in $(seq 1 $((total_validators-1))); do
    hash=$(block_hash $((3030+index)) "$1")
    [[ "$hash" == "$expected" ]] || fail "Validator $index holds block $1 as '$hash', validator 0 as '$expected'"
  done
}

# Waits until every validator is at height $1 or above.
function wait_for_height() {
  wait_for_heights 0 $((total_validators-1)) "$1" "$network_name" 600 2 || fail "The validators did not reach block $1"
}

function freeze_cli() {
  snarkos developer deployment-freeze "$@" --network "$network_id"
}

# Prints the payload of a vote, as `payload` prints it, for the arguments $@.
function vote_payload() {
  freeze_cli payload "$@" --endpoint "$endpoint" | sed -n 2p | sed 's/^ *//'
}

# Signs payload $1 with dev keys $3..., and writes one `<address> <signature>` line per signer to $2.
# `snarkos account sign` does not print the signer's address, so the signer is the member the
# signature verifies for.
function collect_votes() {
  local payload=$1
  local file=$2
  shift 2
  local members signature signer
  members=$(curl -s "$endpoint/v2/$network_name/committee/latest" | jq -r '.members | keys[]')
  : > "$file"
  for key in "$@"; do
    # With `--dev-key`, a line about the key comes before the signature.
    signature=$(snarkos account sign --network "$network_id" --dev-key "$key" --message "$payload" | grep -o 'sign1[a-z0-9]*')
    signer=""
    for member in $members; do
      if snarkos account verify --network "$network_id" -a "$member" -s "$signature" -m "$payload" > /dev/null 2>&1; then
        signer=$member
        break
      fi
    done
    [[ -n "$signer" ]] || fail "No committee member verifies the signature of dev key $key"
    echo "$signer $signature" >> "$file"
  done
}

# Passes a vote with the arguments $@ (for example `--action freeze --duration 2000`): validators 0, 1
# and 2 sign it, `tally` checks it, and validator 3 submits it and waits for it to be confirmed.
function pass_vote() {
  local payload votes
  payload=$(vote_payload "$@")
  [[ "$payload" == "{ aleo_protocol_controls: true,"* ]] || fail "Unexpected payload: $payload"
  votes="$work_dir/votes"
  collect_votes "$payload" "$votes" 0 1 2
  freeze_cli tally --signatures "$votes" --payload "$payload" --endpoint "$endpoint"
  freeze_cli submit --signatures "$votes" --payload "$payload" --dev-key 3 --endpoint "$endpoint" \
    --broadcast --wait --timeout 600
}

# Prints the `freeze` line of `status`.
function freeze_status() {
  freeze_cli status --endpoint "$endpoint" | grep -E "frozen|freeze has passed" || true
}

# Broadcasts the stored deployment, and prints the HTTP status, then the response body.
function broadcast_deployment() {
  local body status
  body="$work_dir/broadcast-body"
  status=$(curl -s -w "%{http_code}" -o "$body" -X POST -H "Content-Type: application/json" \
    --data-binary @"$work_dir/deployment.json" "$endpoint/v2/$network_name/transaction/broadcast")
  echo "$status $(<"$body")"
}

# Fails unless a broadcast of the stored deployment is turned away because deployments are frozen.
function expect_deployment_refused() {
  local response
  response=$(broadcast_deployment)
  [[ "$response" == "422 "*frozen* ]] || fail "A deployment was not refused as frozen ($1): $response"
  log "✅ A deployment was refused as frozen ($1)"
}

wait_for_height $((activation_height + 1))
log "✅ The freeze version is active"

# A program to deploy, and its deployment, built once and broadcast at each step.
mkdir -p "$work_dir/program"
cat > "$work_dir/program/main.aleo" <<EOF
program ${program_name};

function main:
    input r0 as u32.public;
    add r0 1u32 into r1;
    output r1 as u32.public;

constructor:
    assert.eq true true;
EOF
cat > "$work_dir/program/program.json" <<EOF
{ "program": "${program_name}", "version": "0.1.0", "description": "", "license": "", "dependencies": null, "editions": {} }
EOF
(cd "$work_dir/program" && snarkos developer deploy --dev-key 0 --network "$network_id" "--endpoint=$endpoint" \
  --store "$work_dir/deployment.json" --store-format string "$program_name")

# 1. A freeze passes.
log "● Passing a freeze vote..."
pass_vote --action freeze --duration "$freeze_duration"
status=$(freeze_status)
log "ℹ️ $status"
[[ "$status" =~ starts\ at\ block\ ([0-9]+)\ and\ ends\ at\ block\ ([0-9]+) ]] || fail "Unexpected status: $status"
start=${BASH_REMATCH[1]}
end=${BASH_REMATCH[2]}
passed=$((end - freeze_duration))
log "✅ The freeze passed at block $passed: deployments are frozen from block $start until block $end"

# 2. Deployments are turned away during FREEZE_DELAY, and once the freeze is in force.
expect_deployment_refused "during FREEZE_DELAY, at block $(height)"
# The node applies the policy for the block after its tip, so the refusal tests FREEZE_DELAY only if
# the block after the tip was still before the start when the response came back.
after=$(height)
(( after + 1 < start )) || fail "The policy for block $((after + 1)) was in force before the refusal could test FREEZE_DELAY (start $start)"
wait_for_height "$start"
[[ "$(freeze_status)" == "Deployments are frozen from block $start until block $end (exclusive)" ]] \
  || fail "Unexpected status at block $start: $(freeze_status)"
expect_deployment_refused "in force, at block $(height)"

# 3. A thaw passes, and the same deployment is accepted.
log "● Passing a thaw vote..."
pass_vote --action thaw
thawed=$(height)
(( thawed < end )) || fail "The thaw passed at block $thawed, after the freeze ended at $end"
status=$(freeze_cli status --endpoint "$endpoint")
grep -q "Deployments are not frozen" <<< "$status" || fail "Deployments are still frozen after the thaw: $status"
log "✅ The thaw passed by block $thawed"
response=$(broadcast_deployment)
[[ "$response" == "200 "* ]] || fail "The deployment was refused after the thaw: $response"
for _ in $(seq 120); do
  if [[ $(curl -s -o /dev/null -w "%{http_code}" "$endpoint/v2/$network_name/program/$program_name") == 200 ]]; then
    break
  fi
  sleep 1
done
[[ $(curl -s -o /dev/null -w "%{http_code}" "$endpoint/v2/$network_name/program/$program_name") == 200 ]] \
  || fail "The deployment was not confirmed after the thaw"
log "✅ The deployment was accepted after the thaw"

# The validators kept building blocks, and agree on the blocks where the freeze changed.
wait_for_height $(($(height) + 5))
for block in "$passed" "$start" "$thawed"; do
  check_no_fork "$block"
done
log "✅ The validators agree on blocks $passed, $start and $thawed"
log "✅ The deployment freeze devnet test passed"
