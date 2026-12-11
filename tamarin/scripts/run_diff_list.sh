#!/usr/bin/env bash
# run_diff_list.sh OUTDIR HEAP TIMEOUT JOBS  < lines "name model flags..."
# Observational-equivalence runs from a list, JOBS at a time; appends OUTDIR/summary.tsv.
O=$1; H=${2:-4G}; T=${3:-3600}; J=${4:-2}; mkdir -p "$O"
cd "$(dirname "$0")/models"
export PATH=$HOME/tools/tamarin:$HOME/tools/maude:$HOME/pqaka/tools/tamarin:$HOME/pqaka/tools/maude:$PATH
one() {
  local n=$1 m=$2; shift 2; local s=$(date +%s)
  timeout "$T" tamarin-prover --diff --prove --derivcheck-timeout=0 "$@" "$m" +RTS -N2 -M"$H" -RTS > "$O/$n.out" 2>&1
  local rc=$? v; v=$(grep -E 'Observational_equivalence.*(verified|falsified)' "$O/$n.out" | tail -1 | tr -s ' ')
  [ -n "$v" ] || v="NO RESULT (rc=$rc)"
  printf "%s\t%s\t%s\t%ss\t%s\n" "$n" "$m" "$*" $(( $(date +%s)-s )) "$v" >> "$O/summary.tsv"
}
while read -r n m f; do
  [ -z "$n" ] || [ "${n#\#}" != "$n" ] && continue
  while [ "$(jobs -rp | wc -l)" -ge "$J" ]; do sleep 2; done
  one "$n" "$m" $f &
done
wait; echo "ALL DONE $(date)" >> "$O/summary.tsv"
