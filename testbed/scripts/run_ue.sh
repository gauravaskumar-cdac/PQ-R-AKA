#!/usr/bin/env bash
# Starts one OAI nrUE over the RF simulator.
#   ./run_ue.sh <mode> [log]   mode: null | fixed | paper
#     null  : standard null-scheme SUCI (baseline)
#     fixed : PQ-R-AKA+ with the review fixes      (UDM must run variant=fixed)
#     paper : PQ-R-AKA+ exactly as in the paper    (UDM must run variant=paper)
#     pp    : PQ-R-AKA++ (revised/SPEC.md), Phase 3 in the Shield envelope (UDM variant=pp)
#     eciesa: today's ECIES Profile A SUCI (X25519, HN-PKI id 1), standard 5G-AKA
# Needs hn.pk from the UDM machine at $PQRAKA_HN_PK (default ./keys/hn.pk).
# The UE creates a TUN interface after the PDU session; run with sudo for that,
# registration/authentication measurements work without it.
set -euo pipefail
MODE=${1:-fixed}; LOG=${2:-}
OAI=${OAI:-$HOME/openairinterface5g}
HERE=$(cd "$(dirname "$0")" && pwd)
LOGDIR=${LOGDIR:-$HERE/logs}; mkdir -p "$LOGDIR"
LOG=$(realpath -m "${LOG:-$LOGDIR/ue.log}")
# v3.2 changed the UL envelope (49 B, UE nonce); the v3/v3.1 UE binaries need the v3.1 library
case "${UE_BIN:-}" in *.v3|*.v31) PQRAKA_PREFIX=${PQRAKA_PREFIX:-$HOME/tools/pqraka-v31} ;; esac
export LD_LIBRARY_PATH=${PQRAKA_PREFIX:-$HOME/tools/pqraka}/lib:${LD_LIBRARY_PATH:-}
if [ "$MODE" = eciesa ]; then
  unset PQRAKA_HN_PK
  export PQRAKA_ECIES_A_PK=${ECIES_A_KEY:-$HERE/keys/hn_ecies_a.pub}
else
  unset PQRAKA_ECIES_A_PK
fi
if [ "$MODE" = eciesa ]; then :
elif [ "$MODE" != null ]; then
  export PQRAKA_HN_PK=${PQRAKA_HN_PK:-$HERE/keys/hn.pk}
  export PQRAKA_STATE=${PQRAKA_STATE:-$HERE/state/ue_${MODE}.state}
  export PQRAKA_VARIANT=$MODE
  mkdir -p "$(dirname "$PQRAKA_STATE")"
  [ -f "$PQRAKA_HN_PK" ] || { echo "missing $PQRAKA_HN_PK"; exit 1; }
else
  unset PQRAKA_HN_PK
fi
cd "$LOGDIR"
exec "${UE_BIN:-$OAI/cmake_targets/ran_build/build/nr-uesoftmodem}" -r 106 --numerology 1 --band 78 -C 3619200000 --rfsim \
  --rfsimulator.serveraddr ${RFSIM_SERVER:-127.0.0.1} -O "${UE_CONF:-$HERE/ue.pqraka.conf}" ${UE_EXTRA:-} > "$LOG" 2>&1
