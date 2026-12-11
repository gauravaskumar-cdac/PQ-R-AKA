#!/usr/bin/env bash
# E3: testbed checks for review items 1-3 (single host, core in Docker on this PC).
#   T1 downgrade: a K-holding fake network sends an UNSHIELDED challenge to a
#      PQ-R-AKA++ UE (UDM test hook PQRAKA_ATTACK_PLAIN=1). v3 UE vs v3.1 UE.
#   T2 Shield-only at the HN: a null-scheme SUCI naming a PQ subscriber.
#      v3 behaviour (PQRAKA_SHIELD_ONLY=0) vs v3.1 (=1).
#   T3 pending-bootstrap replay: A's bootstrap continuation is dropped, the core
#      later receives A's recorded SUCI_boot again, and the resulting challenge is
#      relayed to A or to B. v3 (core+UE) vs v3.1 (core+UE).
#   ./e3_tests.sh [N]      N runs per cell for T1/T2 (default 10)
#   VS="v3 v31" (versions for T1/T3), NEW=v31 (version for T2); e.g. VS=v32 NEW=v32
set -u
N=${1:-10}
VS=${VS:-v3 v31}; NEW=${NEW:-v31}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
BIN=$ROOT/v3/testbed/bin
OUT=$ROOT/results/testbed/E3_$(date +%Y%m%d_%H%M); mkdir -p "$OUT"
DOCK=$HERE/../open5gs/docker
export CORE=local UE_EXTRA="--log_config.global_log_options level,nocolor,time"
SUM=$OUT/summary.tsv; printf "test\tcell\trun\toutcome\tdetail\n" > "$SUM"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$OUT/e3.log"; }

core() { # <image> <shield_only> <attack_plain> [keep_state]
  "$HERE/stop.sh" all > /dev/null 2>&1
  [ "${4:-}" = keep ] || rm -f "$DOCK/state/pqraka_pp.state" "$DOCK/state/pqraka_pp.state.boot"
  (cd "$DOCK" && IMAGE=$1 PQRAKA_SHIELD_ONLY=$2 PQRAKA_ATTACK_PLAIN=$3 VARIANT=pp \
     docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
  until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done; sleep 3
  docker cp "$DOCK/../tools/add_subscriber.sh" pq-mongo:/tmp/add_subscriber.sh > /dev/null 2>&1
  docker exec pq-mongo bash /tmp/add_subscriber.sh > /dev/null 2>&1
  cp "$DOCK/export/hn.pk" "$HERE/keys/hn.pk"
  rm -f "$HERE/logs/gnb.log"
  (setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &)
  for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done
  sleep 4
}
savecore() { for nf in udm amf ausf; do docker exec pq-open5gs cat /var/log/open5gs/$nf.log > "$OUT/$1.$nf.log"; done; }

# one <test> <cell> <run> <ue_bin> <mode> <state> <conf> [env...]
one() { # retries (up to 3 attempts) a run whose UE never reached NAS (RF-sim cell sync)
  local a
  for a in 1 2 3; do
    one_try "$@"
    grep -qE "ue_rrc_setup_complete_tx|REGISTRATION|Authentication|Security Mode|Assertion|decoy" "$LASTLOG" && break
    log "  (attempt $a: UE never reached NAS; retrying)"
    sed -i '$d' "$SUM"
  done
}
one_try() {
  local t=$1 c=$2 r=$3 bin=$4 mode=$5 st=$6 conf=$7; shift 7
  local L=$OUT/${t}_${c}_${r}.log; LASTLOG=$L
  (env "$@" UE_BIN="$bin" PQRAKA_STATE="$st" UE_CONF="$conf" setsid "$HERE/run_ue.sh" "$mode" "$L" > /dev/null 2>&1 < /dev/null &)
  for _ in $(seq 1 225); do
    grep -qE "REGISTRATION ACCEPT|Registration reject|Authentication Reject|Security Mode refused|Assertion|Exiting execution" "$L" 2>/dev/null && break
    sleep 0.2
  done
  sleep 1.5; "$HERE/stop.sh" ue > /dev/null 2>&1; sleep 2
  local o
  if grep -q "REGISTRATION ACCEPT" "$L"; then o=ACCEPTED
  elif grep -q "Security Mode refused" "$L"; then o=SMC_REFUSED_BY_UE
  elif grep -qE "Assertion|Exiting execution" "$L"; then o=UE_CRASHED
  elif grep -qE "Registration reject|Authentication Reject" "$L"; then o=REJECTED_BY_NETWORK
  elif grep -q "decoy envelope" "$L"; then o=NOT_AUTHENTICATED_DECOY
  else o=NO_RESPONSE; fi
  local d; d=$(grep -oE "UE phase=[0-9] scheme=[CD] bytes=[0-9]+|decoy envelope \([^)]*\)|aka plain|TEST replaying[^\\]*|ue_smc_rx|continuation ok" "$L" | sort -u | tr '\n' ';')
  printf "%s\t%s\t%s\t%s\t%s\n" "$t" "$c" "$r" "$o" "$d" >> "$SUM"
  log "$t $c $r: $o  $d"
}

# ---------------- T1 downgrade ----------------
log "T1: K-holding network sends unshielded challenges (UDM hook)"
core pqraka/open5gs:2.8.0-$NEW 1 1
for i in $(seq 1 "$N"); do
  for v in $VS; do
    one T1 "ue_$v" "$i" "$BIN/nr-uesoftmodem.$v" pp "$HERE/state/e3_t1_$v.state" "$HERE/ue.pqraka.conf"
  done
done
savecore T1

# ---------------- T2 shield-only at the HN ----------------
for so in 0 1; do
  log "T2: null-scheme SUCI for a PQ subscriber, PQRAKA_SHIELD_ONLY=$so"
  core pqraka/open5gs:2.8.0-$NEW "$so" 0
  for i in $(seq 1 "$N"); do
    one T2 "shield_only_$so" "$i" "$BIN/nr-uesoftmodem.$NEW" null "$HERE/state/e3_t2.state" "$HERE/ue.pqraka.conf"
  done
  savecore "T2_so$so"
done

# ---------------- T3 pending-bootstrap replay ----------------
for v in $VS; do
  img=pqraka/open5gs:2.8.0-$v; so=1; [ "$v" = v3 ] && so=0
  for r in $(seq 1 "${N3:-5}"); do
    log "T3 $v run $r: A bootstraps, continuation dropped"
    core "$img" "$so" 0
    SA=$HERE/state/e3_t3_${v}_A.state; rm -f "$SA" "$OUT/A_${v}_$r.suci"
    one T3 "${v}_A_drop" "$r" "$BIN/nr-uesoftmodem.$v" pp "$SA" "$HERE/ue.pqraka.conf" \
        PQRAKA_FORCE_BOOT=1 PQRAKA_DROP_RESULT=1 PQRAKA_SAVE_SUCI="$OUT/A_${v}_$r.suci"
    cp "$SA" "$SA.after"
    # the HN's recent-SUCI cache is in memory: a restart stands in for its eviction
    savecore "T3_${v}_$r.pre"
    core "$img" "$so" 0 keep
    for who in A B; do
      if [ "$who" = A ]; then st=$SA.relay; cp "$SA.after" "$st"; conf=$HERE/ue.pqraka.conf
      else st=$HERE/state/e3_t3_${v}_B.state; rm -f "$st"; conf=$HERE/ue.attacker.conf; fi
      one T3 "${v}_replay_to_$who" "$r" "$BIN/nr-uesoftmodem.$v" pp "$st" "$conf" \
          PQRAKA_REPLAY_SUCI="$OUT/A_${v}_$r.suci"
    done
    savecore "T3_${v}_$r"
  done
done
"$HERE/stop.sh" all > /dev/null 2>&1
log "E3 DONE -> $SUM"
