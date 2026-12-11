#!/usr/bin/env bash
# Full testbed campaign (results in PQAKA/results/testbed/). About 2 hours.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
DOCK=$HERE/../open5gs/docker
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$ROOT/results/testbed/campaign.log"; }
mkdir -p "$ROOT/results/testbed"

log "A clean, fixed core";      "$HERE/campaign.sh" A_clean_fixed fixed 60 null chain boot
log "B clean, pp core";         "$HERE/campaign.sh" B_clean_pp    pp    40 null chain boot
log "C clean, paper core";      "$HERE/campaign.sh" C_clean_paper paper 30 null chain
log "D1 moderate (UL-4/DL-4)";  GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-4.conf "$HERE/campaign.sh" D1_moderate_pp pp 25 null chain boot
log "D2 harsh DL (UL-4/DL-2)";  GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-2.conf "$HERE/campaign.sh" D2_harshdl_pp pp 25 null chain boot

for v in paper fixed pp; do
  log "E attack P2, $v core"
  "$HERE/stop.sh" all
  docker exec pq-open5gs rm -f "/var/lib/open5gs/pqraka_${v}.state" 2>/dev/null
  (cd "$DOCK" && VARIANT=$v docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
  until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done; sleep 3
  (setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &)
  for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done; sleep 4
  OUT=$ROOT/results/testbed/E_attack_$v; mkdir -p "$OUT"
  extra=""; [ $v != paper ] && extra="GEN_SWEEP=1"
  env $extra "$HERE/attack_unauth_bootstrap.sh" $v camp > "$OUT/outcome.txt" 2>&1
  cp -r "$HERE/logs/attack_${v}_camp/." "$OUT/" 2>/dev/null
  docker exec pq-open5gs grep "\[PQRAKA\]" /var/log/open5gs/udm.log > "$OUT/sidf_events.txt" 2>/dev/null
  cat "$OUT/outcome.txt" | tee -a "$ROOT/results/testbed/campaign.log"
done
"$HERE/stop.sh" all
log "ALL CAMPAIGNS DONE"
