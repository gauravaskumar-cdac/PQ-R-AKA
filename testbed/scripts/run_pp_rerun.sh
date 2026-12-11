#!/usr/bin/env bash
# Re-run of the PQ-R-AKA++ blocks after the UE RAND fix (nas->security.rand).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); DOCK=$HERE/../open5gs/docker
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$ROOT/results/testbed/campaign.log"; }
log "RERUN after UE RAND fix: B2 clean, pp core"
"$HERE/campaign.sh" B2_clean_pp pp 40 null chain boot
log "RERUN D1b moderate (UL-4/DL-4)"
GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-4.conf "$HERE/campaign.sh" D1b_moderate_pp pp 25 null chain boot
log "RERUN D2b harsh DL (UL-4/DL-2)"
GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-2.conf "$HERE/campaign.sh" D2b_harshdl_pp pp 25 null chain boot
log "RERUN E attack P2, pp core"
"$HERE/stop.sh" all
docker exec pq-open5gs rm -f /var/lib/open5gs/pqraka_pp.state 2>/dev/null
(cd "$DOCK" && VARIANT=pp docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done; sleep 3
(setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &)
for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done; sleep 4
OUT=$ROOT/results/testbed/E2_attack_pp; mkdir -p "$OUT"
GEN_SWEEP=1 "$HERE/attack_unauth_bootstrap.sh" pp camp2 > "$OUT/outcome.txt" 2>&1
cp -r "$HERE/logs/attack_pp_camp2/." "$OUT/" 2>/dev/null
docker exec pq-open5gs grep "\[PQRAKA\]" /var/log/open5gs/udm.log > "$OUT/sidf_events.txt" 2>/dev/null
cat "$OUT/outcome.txt" | tee -a "$ROOT/results/testbed/campaign.log"
"$HERE/stop.sh" all
log "PP RERUN DONE"
