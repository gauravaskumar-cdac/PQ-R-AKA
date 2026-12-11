#!/usr/bin/env bash
# Prove trace lemmas of one Tamarin model, one process per lemma, in parallel.
#
#   ./run_lemmas.sh -m MODEL -l LEMMAS -o OUTDIR [-j JOBS] [-t TIMEOUT_S] [-H HEAP]
#                   [-n THREADS] [-D FLAG]... [-G MIN_FREE_GB]
#
#   -m  model file (.spthy)
#   -l  lemma list: a file (one name per line, # comments allowed), a comma-separated
#       list, or the word "all" (every lemma of the model, in file order)
#   -o  output directory; the model (and any oracle_*.py next to it) is copied there,
#       and every result is written there (summary.tsv, <lemma>.out/.err/.time)
#   -j  lemmas in parallel (default 4)        -t  timeout per lemma in s (default 14400)
#   -H  GHC heap limit per lemma (default 32G) -n  GHC threads per lemma (default 4)
#   -D  preprocessor flag, repeatable (e.g. -D BWS, -D DEPTH5, -D CLEAR)
#   -G  memory guard: if MemAvailable drops below this many GB, kill the largest
#       tamarin-prover OF THIS RUN (Linux only; logged to OUTDIR/memguard.log)
#
# Resumable: a lemma that already has a verdict in OUTDIR/summary.tsv is skipped.
# summary.tsv columns: lemma, time, peak memory, verdict (or NO RESULT (exit code)).
#   exit 124 = timeout, 251 = GHC heap limit, 137/143 = killed (OOM killer / guard / you).
set -u
JOBS=4; TO=14400; HEAP=32G; THREADS=4; GUARD=0; MODEL=""; LEMMAS=""; OUT=""; FLAGS=()
while getopts "m:l:o:j:t:H:n:D:G:h" o; do
  case $o in
    m) MODEL=$OPTARG;; l) LEMMAS=$OPTARG;; o) OUT=$OPTARG;; j) JOBS=$OPTARG;; t) TO=$OPTARG;;
    H) HEAP=$OPTARG;; n) THREADS=$OPTARG;; D) FLAGS+=("-D$OPTARG");; G) GUARD=$OPTARG;;
    *) sed -n '2,22p' "$0"; exit 1;;
  esac
done
[ -n "$MODEL" ] && [ -n "$LEMMAS" ] && [ -n "$OUT" ] || { sed -n '2,22p' "$0"; exit 1; }
command -v tamarin-prover > /dev/null || { echo "tamarin-prover not on PATH"; exit 1; }
command -v maude > /dev/null || { echo "maude not on PATH"; exit 1; }
TIMEOUT=timeout; command -v timeout > /dev/null || TIMEOUT=gtimeout   # macOS: brew install coreutils
command -v $TIMEOUT > /dev/null || { echo "need GNU timeout (coreutils)"; exit 1; }

mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
MODEL_DIR=$(cd "$(dirname "$MODEL")" && pwd)
if [ -f "$OUT/model.spthy" ] && ! cmp -s "$MODEL" "$OUT/model.spthy"; then
  echo "OUTDIR already holds a DIFFERENT model.spthy; use a new OUTDIR (results must match their model)"; exit 1
fi
cp "$MODEL" "$OUT/model.spthy"
cp "$MODEL_DIR"/oracle_*.py "$OUT/" 2> /dev/null || true
printf "%s\n" "${FLAGS[@]:-}" > "$OUT/flags.txt"
ulimit -n 65536 2> /dev/null || true

# lemma list
LIST=$OUT/todo.txt
if [ "$LEMMAS" = all ]; then
  grep -oE '^lemma [A-Za-z0-9_]+' "$OUT/model.spthy" | awk '{print $2}' | awk '!s[$0]++' > "$LIST"
elif [ -f "$LEMMAS" ]; then
  sed -e 's/#.*//' -e 's/[[:space:]]//g' "$LEMMAS" | grep -v '^$' > "$LIST"
else
  echo "$LEMMAS" | tr ',' '\n' | sed 's/[[:space:]]//g' | grep -v '^$' > "$LIST"
fi
# check names, skip those already decided
: > "$OUT/queue.txt"
while read -r l; do
  grep -qE "^lemma $l( |:|\[)" "$OUT/model.spthy" || { echo "WARNING: no lemma '$l' in model, skipped"; continue; }
  if [ -f "$OUT/summary.tsv" ] && grep -P "^$l\t" "$OUT/summary.tsv" | grep -qE 'verified|falsified'; then
    echo "already decided: $l"; continue
  fi
  echo "$l" >> "$OUT/queue.txt"
done < "$LIST"
N=$(wc -l < "$OUT/queue.txt"); echo "model=$MODEL flags=${FLAGS[*]:-none} lemmas=$N jobs=$JOBS timeout=${TO}s heap=$HEAP -> $OUT"
[ "$N" -gt 0 ] || exit 0

TIMECMD=""
/usr/bin/time -f "%e %M" -o /dev/null true 2> /dev/null && TIMECMD=1
export OUT TO HEAP THREADS TIMEOUT TIMECMD
export FLAGSTR="${FLAGS[*]:-}"
job() {
  local l=$1 rc v t m s0
  cd "$OUT" || exit 1
  s0=$(date +%s)
  if [ -n "$TIMECMD" ]; then
    /usr/bin/time -f "%e %M" -o "$l.time" $TIMEOUT "$TO" tamarin-prover --derivcheck-timeout=0 $FLAGSTR \
      --prove="$l" model.spthy +RTS -N"$THREADS" -M"$HEAP" -RTS > "$l.out" 2> "$l.err"
    rc=$?
  else
    $TIMEOUT "$TO" tamarin-prover --derivcheck-timeout=0 $FLAGSTR --prove="$l" model.spthy \
      +RTS -N"$THREADS" -M"$HEAP" -RTS > "$l.out" 2> "$l.err"
    rc=$?; echo "$(( $(date +%s) - s0 )) 0" > "$l.time"
  fi
  v=$(grep -E "^[[:space:]]+$l \((all-traces|exists-trace)\): " "$l.out" | tail -1 | sed -E 's/^[[:space:]]+//')
  if [ -z "$v" ]; then
    v="NO RESULT (exit $rc"; [ $rc = 124 ] && v="$v, timeout"; [ $rc = 251 ] && v="$v, heap"; v="$v)"
  fi
  t=$(awk '{print $1}' "$l.time" | tail -1); m=$(awk '{print $2}' "$l.time" | tail -1)
  printf "%s\t%s s\t%s KB\t%s\n" "$l" "${t:-?}" "${m:-?}" "$v" >> "$OUT/summary.tsv"
  echo "[$(date +%H:%M:%S)] $l: $v"
}
export -f job

guard() {   # kill the largest tamarin-prover whose cwd is OUT when memory runs low
  while sleep 10; do
    avail=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)
    [ "$avail" -ge "$GUARD" ] && continue
    big=$(for p in $(pgrep -x tamarin-prover); do
            [ "$(readlink /proc/$p/cwd 2> /dev/null)" = "$OUT" ] && echo "$(awk '/VmRSS/{print $2}' /proc/$p/status) $p"
          done | sort -rn | head -1)
    [ -n "$big" ] || continue
    pid=${big#* }
    echo "$(date -Is) avail=${avail}G kill $pid $(tr '\0' ' ' < /proc/$pid/cmdline | grep -oE 'prove=[A-Za-z0-9_]+')" >> "$OUT/memguard.log"
    kill "$pid"; sleep 20
  done
}
GPID=""
if [ "$GUARD" -gt 0 ] && [ -r /proc/meminfo ]; then guard & GPID=$!; fi

xargs -P "$JOBS" -n 1 bash -c 'job "$0"' < "$OUT/queue.txt"
[ -n "$GPID" ] && kill "$GPID" 2> /dev/null
echo "ALL DONE $(date)" >> "$OUT/summary.tsv"
echo "done: $(grep -cE 'verified|falsified' "$OUT/summary.tsv") decided, see $OUT/summary.tsv"
