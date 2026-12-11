#!/usr/bin/env bash
# Blocks B-E of the PQ-R-AKA++ campaign with the core in Docker on this PC (single host),
# used while the compute server was unavailable. Same core build as the two-node blocks.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
export CORE=local ECIES_A_KEY=$HERE/keys/hn_ecies_a_local.pub
LOG=$ROOT/results/testbed/local_campaign.log
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
NB=${NB:-100}; NC=${NC:-50}; ND=${ND:-40}
log "B deep chain: $NB consecutive SUCI_ratchet"
"$HERE/campaign.sh" L_B_chain pp "$NB" chain
log "C R3 re-challenge: forced round-0 MAC failure"
PQRAKA_FORCE_FAIL=mac "$HERE/campaign.sh" L_C_macfail pp "$NC" chain
log "C R3 re-challenge: forced round-0 sync failure"
PQRAKA_FORCE_FAIL=sync "$HERE/campaign.sh" L_C_syncfail pp "$NC" chain
log "C control: no forced failure"
"$HERE/campaign.sh" L_C_control pp "$NC" chain
log "D1 moderate channel (UL -4 dB / DL -4 dB noise)"
GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-4.conf "$HERE/campaign.sh" L_D1_moderate pp "$ND" null ecies chain boot
log "D2 harsh downlink (UL -4 dB / DL -2 dB noise)"
GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-2.conf "$HERE/campaign.sh" L_D2_harshdl pp "$ND" null ecies chain boot
log "E attack P2 (unauthenticated bootstrap) against PQ-R-AKA++"
OUT=$ROOT/results/testbed/L_E_attack_pp; mkdir -p "$OUT"
"$HERE/stop.sh" all
DOCK=$HERE/../open5gs/docker
docker exec pq-open5gs rm -f /var/lib/open5gs/pqraka_pp.state
(cd "$DOCK" && VARIANT=pp docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done; sleep 3
cp "$DOCK/export/hn.pk" "$HERE/keys/hn.pk"
(setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &)
for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done; sleep 4
FORGED=6 "$HERE/attack_unauth_bootstrap.sh" pp local > "$OUT/outcome.txt" 2>&1
cp -r "$HERE/logs/attack_pp_local/." "$OUT/" 2>/dev/null
for nf in udm amf ausf; do docker exec pq-open5gs cat /var/log/open5gs/$nf.log > "$OUT/$nf.log"; done
grep -h "\[PQRAKA\]" "$OUT/udm.log" > "$OUT/sidf_events.txt"
tee -a "$LOG" < "$OUT/outcome.txt"
"$HERE/stop.sh" all
log "ALL LOCAL BLOCKS DONE"
