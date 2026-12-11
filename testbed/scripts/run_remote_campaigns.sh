#!/usr/bin/env bash
# Two-node PQ-R-AKA++ campaign: RAN (OAI gNB + nrUE, RF simulator) on this PC, 5G core
# (Open5GS + SIDF + Phase-3 Shield) on the compute server, N2 over the LAN.
# Results: ../../results/testbed/R_*/ ; log: ../../results/testbed/remote_campaign.log
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
export CORE=remote
LOG=$ROOT/results/testbed/remote_campaign.log
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
mkdir -p "$ROOT/results/testbed"
NA=${NA:-200}; NB=${NB:-100}; NC=${NC:-50}; ND=${ND:-50}

log "A clean channel, 4 schemes interleaved, N=$NA"
"$HERE/campaign.sh" R_A_clean pp "$NA" null ecies chain boot
log "B deep chain: $NB consecutive SUCI_ratchet"
"$HERE/campaign.sh" R_B_chain pp "$NB" chain
log "C R3 re-challenge: forced round-0 MAC failure"
PQRAKA_FORCE_FAIL=mac "$HERE/campaign.sh" R_C_macfail pp "$NC" chain
log "C R3 re-challenge: forced round-0 sync failure"
PQRAKA_FORCE_FAIL=sync "$HERE/campaign.sh" R_C_syncfail pp "$NC" chain
log "D1 moderate channel (UL -4 dB / DL -4 dB noise)"
GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-4.conf "$HERE/campaign.sh" R_D1_moderate pp "$ND" null ecies chain boot
log "D2 harsh downlink (UL -4 dB / DL -2 dB noise)"
GNB_UL_NOISE=-4 UE_DL_CONF=$HERE/chan/ue.noise-2.conf "$HERE/campaign.sh" R_D2_harshdl pp "$ND" null ecies chain boot

log "E attack P2 (unauthenticated bootstrap) against PQ-R-AKA++"
OUT=$ROOT/results/testbed/R_E_attack_pp; mkdir -p "$OUT"
"$HERE/stop.sh" all
ssh server "cd pqaka/core2 && ./core_ctl.sh restart pp" > /dev/null
scp -q server:pqaka/core2/rootfs-core/etc/open5gs/pqraka/hn.pk "$HERE/keys/hn.pk"
(setsid "$HERE/run_gnb.sh" 10.252.5.209 10.252.6.55 > /dev/null 2>&1 < /dev/null &)
for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done; sleep 4
FORGED=6 "$HERE/attack_unauth_bootstrap.sh" pp remote > "$OUT/outcome.txt" 2>&1
cp -r "$HERE/logs/attack_pp_remote/." "$OUT/" 2>/dev/null
for nf in udm amf ausf; do ssh server "cat pqaka/core2/rootfs-core/var/log/open5gs/$nf.log" > "$OUT/$nf.log"; done
grep -h "\[PQRAKA\]" "$OUT/udm.log" > "$OUT/sidf_events.txt"
tee -a "$LOG" < "$OUT/outcome.txt"
"$HERE/stop.sh" all
log "ALL REMOTE CAMPAIGNS DONE"
