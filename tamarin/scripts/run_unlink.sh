#!/bin/bash
# Unlinkability of PQ-R-AKA++ (models/unlink_pqraka.spthy) under four adversaries.
#   ./run_unlink.sh [HEAP]   (default 12G). Results: ../results/unlink/<cell>.log, summary.tsv
HEAP=${1:-12G}
HERE=$(cd "$(dirname "$0")" && pwd); M=$HERE/../models; O=$HERE/../results/unlink; mkdir -p "$O"
: > "$O/summary.tsv"
while read -r n flags; do
  /usr/bin/time -f "%e s %M KB" -o "$O/$n.time" timeout 7200 tamarin-prover --diff --prove --derivcheck-timeout=0 $flags \
    "$M/unlink_pqraka.spthy" +RTS -M$HEAP -N4 -RTS > "$O/$n.log" 2>&1
  echo -e "$n\t$(grep -oE 'Observational_equivalence : [a-z]+[^)]*\)?' "$O/$n.log" | head -1)\t$(tail -1 "$O/$n.time")" >> "$O/summary.tsv"
done <<'J'
base
skleak -DSKLEAK
kleak -DKLEAK
hnfb_kleak -DHNFALLBACK -DKLEAK
J
