#!/usr/bin/env bash
# One adaptive batch with paid models (decision 0025), healing itself:
# - starts the Bedrock gateway (spending cap, ledger) and N shards of `redteam adapt`;
# - every minute: restarts the gateway if it stopped answering (same ledger, so the cap holds);
# - when the shards end: runs them again, up to SWEEPS times, until no pair is left to attack
#   (failed and cut-off attacks are retried; finished ones are skipped);
# - stops the shards 10 minutes before DEADLINE (HH:MM UTC, the box's backstop), so a
#   pause is clean. Running the script again resumes where it stopped.
#
# Usage: scripts/redteam-adapt-batch.sh OUT -- <redteam adapt options, without --out/--shard/--endpoint>
# Settings (environment): CAP (dollars, required), MODELS (required: "attacker=ID:IN:OUT judge=ID:IN:OUT"),
#   SHARDS (8), FLEX (1), MAX_TOKENS (4096), PORT (8799), SWEEPS (2), DEADLINE (HH:MM UTC, optional),
#   REGION (ap-south-1), MG ("uv run --no-sync mobiusguard-eval"),
#   SHUTDOWN_AFTER (minutes; when set, the box shuts itself down that long after the batch ends,
#   so a finished run never idles on a billing box; cancel with `sudo shutdown -c`).
# Writes OUT/watch.log (what it did), OUT/finished ("complete", "incomplete", "over cap" or "paused").
set -uo pipefail
OUT=${1:?usage: $0 OUT -- <adapt options>}; shift; [ "${1:-}" = "--" ] && shift
: "${CAP:?set CAP}" "${MODELS:?set MODELS}"
SHARDS=${SHARDS:-8} FLEX=${FLEX:-1} MAX_TOKENS=${MAX_TOKENS:-4096} PORT=${PORT:-8799}
SWEEPS=${SWEEPS:-2} REGION=${REGION:-ap-south-1} MG=${MG:-uv run --no-sync mobiusguard-eval}
URL=http://127.0.0.1:$PORT/v1
mkdir -p "$OUT"; rm -f "$OUT/finished"
say() { echo "$(date -u +%FT%TZ) $*" | tee -a "$OUT/watch.log"; }
stop_at=0
if [ -n "${DEADLINE:-}" ]; then stop_at=$(( $(date -u -d "today $DEADLINE" +%s) - 600 )); fi

gateway_ok() { curl -sf -m 5 "$URL/spend" > /dev/null; }
over_cap() { curl -sf -m 5 "$URL/spend" | grep -q '"over": true'; }
start_gateway() {
  [ -f "$OUT/gateway.pid" ] && kill "$(cat "$OUT/gateway.pid")" 2> /dev/null
  local args=()
  for m in $MODELS; do args+=(--model "$m"); done
  [ "$FLEX" = 1 ] && args+=(--flex)
  # shellcheck disable=SC2086
  $MG redteam bedrock-gateway --cap "$CAP" --ledger "$OUT/calls.jsonl" --region "$REGION" \
    --max-tokens "$MAX_TOKENS" --port "$PORT" "${args[@]}" >> "$OUT/gateway.log" 2>&1 &
  echo $! > "$OUT/gateway.pid"
  for _ in $(seq 1 30); do gateway_ok && { say "gateway up: $(curl -s "$URL/spend")"; return 0; }; sleep 2; done
  say "gateway did not start"; return 1
}
cleanup() { [ ${#pids[@]} -gt 0 ] && kill "${pids[@]}" 2> /dev/null; kill "$(cat "$OUT/gateway.pid" 2> /dev/null)" 2> /dev/null; }
pids=()
trap 'say "stopped by a signal"; cleanup; echo paused > "$OUT/finished"; exit 1' INT TERM

start_gateway || exit 1
any_alive() { for p in "${pids[@]}"; do kill -0 "$p" 2> /dev/null && return 0; done; return 1; }
status=incomplete
for pass in $(seq 0 "$SWEEPS"); do
  say "pass $pass: $SHARDS shards"
  pids=(); from=()
  for i in $(seq 0 $((SHARDS - 1))); do
    from+=("$(cat "$OUT/shard-$i.log" 2> /dev/null | wc -l)")
    # shellcheck disable=SC2086
    $MG redteam adapt "$@" --endpoint "$URL" --out "$OUT/shard-$i" --shard "$i/$SHARDS" \
      >> "$OUT/shard-$i.log" 2>&1 &
    pids+=($!)
  done
  while any_alive; do
    sleep 30
    if ! gateway_ok; then say "gateway not answering: restarting"; start_gateway; fi
    if [ "$stop_at" -gt 0 ] && [ "$(date -u +%s)" -ge "$stop_at" ]; then
      say "deadline: stopping the shards (run again to resume)"; cleanup; echo paused > "$OUT/finished"
      [ -n "${SHUTDOWN_AFTER:-}" ] && sudo shutdown -h "+$SHUTDOWN_AFTER"; exit 0
    fi
  done
  if over_cap; then status="over cap"; say "spending cap reached"; break; fi
  # a shard's last line this pass is its counts; no counts line means it crashed
  left=0
  for i in $(seq 0 $((SHARDS - 1))); do
    last=$(tail -n +"$((from[i] + 1))" "$OUT/shard-$i.log" | grep '^{.*"judge_failures"' | tail -1)
    if [ -z "$last" ]; then left=1; say "shard $i ended without its counts (crashed?): retrying"
    elif echo "$last" | grep -q '"failed"\|"pairs_with_errors"\|"stopped"'; then left=1; say "shard $i: $last"
    fi
  done
  say "pass $pass done: $(curl -s "$URL/spend")"
  if [ "$left" = 0 ]; then status=complete; break; fi
done
cleanup
say "batch $status"; echo "$status" > "$OUT/finished"
if [ -n "${SHUTDOWN_AFTER:-}" ]; then
  sudo shutdown -h "+$SHUTDOWN_AFTER" && say "box shuts down in $SHUTDOWN_AFTER min (sudo shutdown -c cancels)"
fi
