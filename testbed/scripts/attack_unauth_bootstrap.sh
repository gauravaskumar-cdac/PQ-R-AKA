#!/usr/bin/env bash
# Over-the-air reproduction of finding P2 (unauthenticated bootstrap).
#   ./attack_unauth_bootstrap.sh <paper|fixed> [tag]
# The UDM must run the same variant (VARIANT=paper|fixed docker compose up -d open5gs).
#  1. victim registers twice (SUCI_boot, then SUCI_ratchet)          -> accepted
#  2. attacker (victim's IMSI, wrong K) sends K forged SUCI_boot       -> AKA fails (no K),
#     but the paper UDM has already installed the attacker's epoch
#  3. victim registers again with SUCI_ratchet                         -> paper: rejected (desync)
#  4. victim falls back to SUCI_boot                                   -> paper: rejected (gen window exhausted)
set -uo pipefail
MODE=${1:?paper|fixed}; TAG=${2:-$(date +%H%M%S)}; K=${FORGED:-6}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/logs/attack_${MODE}_$TAG; mkdir -p "$OUT"
export UE_EXTRA="--log_config.global_log_options level,nocolor,time"
VSTATE=$HERE/state/victim_${MODE}_$TAG.state; ASTATE=$HERE/state/attacker_${MODE}_$TAG.state

one() { # <label> <state> <conf>
  local L=$OUT/$1.log
  (PQRAKA_STATE=$2 UE_CONF=$3 PQRAKA_FORCE_BOOT=${PQRAKA_FORCE_BOOT:-0} setsid "$HERE/run_ue.sh" "$MODE" "$L" > /dev/null 2>&1 < /dev/null &)
  for _ in $(seq 1 150); do
    grep -qE "REGISTRATION ACCEPT|Registration reject|Authentication Reject|Assertion|Exiting execution" "$L" 2>/dev/null && break
    sleep 0.2
  done
  sleep 1; "$HERE/stop.sh" ue; sleep 2
  local res; res=$(grep -qE "REGISTRATION ACCEPT" "$L" && echo ACCEPTED || echo REJECTED/FAILED)
  printf "%-14s %-28s %s\n" "$1" "$(grep -oE "UE phase=[0-9] scheme=[CD] bytes=[0-9]+" "$L" | head -1)" "$res"
}
echo "variant=$MODE"
one victim_1 "$VSTATE" "$HERE/ue.pqraka.conf"
one victim_2 "$VSTATE" "$HERE/ue.pqraka.conf"
# the attacker keeps its own counter, so successive forgeries walk gen through the UDM window
if [ "${GEN_SWEEP:-0}" = 1 ]; then
  # attacker-controlled software can set gen freely: try every 4-bit hint once
  PQRAKA_FORCE_BOOT=1 one "attacker_init" "$ASTATE" "$HERE/ue.attacker.conf"
  for g in $(seq 0 15); do
    python3 "$HERE/set_ue_gen.py" "$ASTATE" "$g" > /dev/null
    PQRAKA_FORCE_BOOT=1 one "attacker_gen$((g+1))" "$ASTATE" "$HERE/ue.attacker.conf"
  done
else
  for i in $(seq 1 "$K"); do PQRAKA_FORCE_BOOT=1 one "attacker_$i" "$ASTATE" "$HERE/ue.attacker.conf"; done
fi
one victim_3 "$VSTATE" "$HERE/ue.pqraka.conf"
one victim_4 "$VSTATE" "$HERE/ue.pqraka.conf"
