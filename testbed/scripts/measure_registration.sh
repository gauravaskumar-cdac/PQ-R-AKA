#!/usr/bin/env bash
# Phase A of the paper's plan: N registrations per scheme, one fresh UE process each.
# OAI does not persist the GUTI, so every run is a SUCI-based initial registration;
# PQ-R-AKA state does persist, so run 1 is Phase 1 (SUCI_boot) and runs 2..N are Phase 2.
#   ./measure_registration.sh <null|fixed|paper> <N> [tag]
# Needs a running gNB (run_gnb.sh) and, for fixed/paper, a UDM running the same variant.
# Output: logs/<mode>_<tag>/run_XXX.log, results.csv, summary.txt (nothing is deleted).
set -uo pipefail
MODE=${1:?mode}; N=${2:-20}; TAG=${3:-$(date +%Y%m%d_%H%M%S)}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/logs/${MODE}_$TAG; mkdir -p "$OUT"
export PQRAKA_STATE=$HERE/state/ue_${MODE}_$TAG.state     # fresh chain per campaign
export UE_EXTRA="--log_config.global_log_options level,nocolor,time ${UE_EXTRA:-}"
TO=${TIMEOUT:-40}
for i in $(seq -f "%03g" 1 "$N"); do
  L=$OUT/run_$i.log
  (setsid "$HERE/run_ue.sh" "$MODE" "$L" > /dev/null 2>&1 < /dev/null &)
  for _ in $(seq 1 $((TO*5))); do
    grep -qE "REGISTRATION ACCEPT|Registration reject|Assertion|Exiting execution" "$L" 2>/dev/null && break
    sleep 0.2
  done
  sleep 1
  "$HERE/stop.sh" ue
  printf "run %s: %s\n" "$i" "$(grep -qE 'REGISTRATION ACCEPT' "$L" && echo accepted || echo FAILED)"
  sleep "${GAP:-2}"
done
python3 "$HERE/parse_logs.py" "$OUT" --summary > "$OUT/results.csv" 2> "$OUT/summary.txt"
cat "$OUT/summary.txt"
