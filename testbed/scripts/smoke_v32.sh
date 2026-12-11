#!/usr/bin/env bash
# v3.2 smoke test: PQ-R-AKA++ registrations end to end (UE nonce in the UL envelope).
#   ./smoke_v32.sh [N]   N registrations with one UE state (1st bootstraps, rest ratchet)
set -u
N=${1:-5}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
BIN=$ROOT/v3/testbed/bin; DOCK=$HERE/../open5gs/docker
OUT=$ROOT/results/testbed/SMOKE32_$(date +%Y%m%d_%H%M); mkdir -p "$OUT"
export CORE=local UE_EXTRA="--log_config.global_log_options level,nocolor,time"
"$HERE/stop.sh" all > /dev/null 2>&1; rm -f "$DOCK/state/pqraka_pp.state"
(cd "$DOCK" && IMAGE=pqraka/open5gs:2.8.0-v32 PQRAKA_SHIELD_ONLY=1 PQRAKA_ATTACK_PLAIN=0 VARIANT=pp \
   docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done; sleep 3
docker cp "$DOCK/../tools/add_subscriber.sh" pq-mongo:/tmp/add_subscriber.sh > /dev/null 2>&1
docker exec pq-mongo bash /tmp/add_subscriber.sh > /dev/null 2>&1
cp "$DOCK/export/hn.pk" "$HERE/keys/hn.pk"; rm -f "$HERE/logs/gnb.log"
(setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &)
for _ in $(seq 1 60); do grep -q "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done; sleep 4
ST=$HERE/state/smoke_v32.state; rm -f "$ST"
for i in $(seq 1 "$N"); do
  L=$OUT/reg_$i.log
  for a in 1 2 3; do
    (UE_BIN="$BIN/nr-uesoftmodem.v32" PQRAKA_STATE="$ST" setsid "$HERE/run_ue.sh" pp "$L" > /dev/null 2>&1 < /dev/null &)
    for _ in $(seq 1 225); do
      grep -qE "REGISTRATION ACCEPT|Registration reject|Authentication Reject|Security Mode refused|Assertion" "$L" 2>/dev/null && break; sleep 0.2
    done
    sleep 1.5; "$HERE/stop.sh" ue > /dev/null 2>&1; sleep 2
    grep -q "ue_rrc_setup_complete_tx" "$L" && break
  done
  o=OTHER; grep -q "REGISTRATION ACCEPT" "$L" && o=ACCEPTED
  echo "reg $i: $o $(grep -oE 'UE phase=[0-9] scheme=[CD] bytes=[0-9]+|ul_bytes=[0-9]+|decoy envelope \([^)]*\)' "$L" | sort -u | tr '\n' ' ')" | tee -a "$OUT/summary.txt"
done
for nf in udm amf ausf; do docker exec pq-open5gs cat /var/log/open5gs/$nf.log > "$OUT/$nf.log"; done
"$HERE/stop.sh" all > /dev/null 2>&1
grep -hE 'envelope mismatch|ul_bytes|phase=3 av' "$OUT/ausf.log" "$OUT/udm.log" | tail -4
