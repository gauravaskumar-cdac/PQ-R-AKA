#!/usr/bin/env bash
# Observational-equivalence (--diff) runs: one process per variant, in parallel.
#
#   ./run_diff.sh PRESET [OUTDIR] [HEAP]
#   PRESET:
#     session   models/unlink_session.spthy   KSECRET, KLEAK, KLEAK_CLEARAUTN
#     failure   models/unlink_failure.spthy   PAPER (outcome-dependent reaction), PP (R3)
#
# Output: OUTDIR/<variant>.out/.err/.time, OUTDIR/model.spthy, OUTDIR/diff_summary.tsv.
# Expected results (as of 2026-10-09; see README.md):
#   session: KSECRET verified, KLEAK verified, KLEAK_CLEARAUTN falsified (16 steps)
#   failure: PAPER falsified (13 steps), PP verified
set -u
PRESET=${1:?preset: session | failure}; OUT=${2:-results/diff_$PRESET}; HEAP=${3:-32G}
HERE=$(cd "$(dirname "$0")" && pwd)
command -v tamarin-prover > /dev/null || { echo "tamarin-prover not on PATH"; exit 1; }
TIMEOUT=timeout; command -v timeout > /dev/null || TIMEOUT=gtimeout
case $PRESET in
  session) M=unlink_session.spthy
           V=("KSECRET:" "KLEAK:-DKLEAK" "KLEAK_CLEARAUTN:-DKLEAK -DCLEARAUTN");;
  failure) M=unlink_failure.spthy; V=("PAPER:" "PP:-DPP");;
  *) echo "unknown preset"; exit 1;;
esac
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); cp "$HERE/models/$M" "$OUT/model.spthy"
cd "$OUT"
for v in "${V[@]}"; do
  name=${v%%:*}; flags=${v#*:}
  ( if /usr/bin/time -f "%e %M" -o /dev/null true 2> /dev/null; then
      /usr/bin/time -f "%e %M" -o "$name.time" $TIMEOUT 43200 tamarin-prover --diff $flags --prove model.spthy \
        +RTS -N4 -M"$HEAP" -RTS > "$name.out" 2> "$name.err"
    else
      $TIMEOUT 43200 tamarin-prover --diff $flags --prove model.spthy +RTS -N4 -M"$HEAP" -RTS > "$name.out" 2> "$name.err"
    fi
    r=$(grep -E "DiffLemma:" "$name.out" | sed -E 's/^[[:space:]]+//'); [ -z "$r" ] && r="NO RESULT"
    printf "%s\t%s\t%s\n" "$name" "$flags" "$r" >> diff_summary.tsv
    echo "[$(date +%H:%M:%S)] $name: $r" ) &
done
wait
echo "done -> $OUT/diff_summary.tsv"
